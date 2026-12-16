"""Regression tests for the final-review findings."""
import pytest

from users import change_password, create_user


@pytest.mark.parametrize("target", [
    "/%09/evil.com", "//evil.com", "/\\evil.com", "/%0d%0a/x", "/%0a/x",
    "https://evil.com", "javascript:alert(1)", "/%20/evil.com",
])
def test_unsafe_next_targets_go_to_profile(client, make_user, target):
    make_user("gary", "Green-Otter-17!")
    r = client.post(f"/login?next={target}", data={"username": "gary", "password": "Green-Otter-17!"})
    assert r.status_code == 302 and r.headers["Location"] == "/profile"


def _steal(client):
    return client.get_cookie("session").value


def _replay(app, cookie):
    thief = app.test_client()
    thief.set_cookie("session", cookie)
    return thief


def test_old_cookie_rejected_after_logout(app, client, make_user, login):
    make_user("gary", "Green-Otter-17!"); login(client, "gary", "Green-Otter-17!")
    stolen = _steal(client)
    client.post("/logout")
    assert _replay(app, stolen).get("/profile").status_code == 302


def test_other_sessions_rejected_after_password_change(app, make_user, login):
    make_user("gary", "Green-Otter-17!")
    laptop, phone = app.test_client(), app.test_client()
    login(laptop, "gary", "Green-Otter-17!"); login(phone, "gary", "Green-Otter-17!")
    laptop.post("/profile/password", data={"current": "Green-Otter-17!", "new": "Blue-Falcon-42!", "confirm": "Blue-Falcon-42!"})
    assert laptop.get("/profile").status_code == 200   # the device that changed it stays in
    assert phone.get("/profile").status_code == 302    # every other session is kicked out


def test_deleted_users_cookie_cannot_open_new_account(app, make_user, login):
    admin, mallory = app.test_client(), app.test_client()
    make_user("alice", "Blue-Falcon-42!", role="admin"); m = make_user("mallory", "Green-Otter-17!")
    login(admin, "alice", "Blue-Falcon-42!"); login(mallory, "mallory", "Green-Otter-17!")
    stolen = _steal(mallory)
    admin.post(f"/admin/users/{m.id}/delete")
    victim = make_user("victim", "Red-Panda-88!x")
    assert victim.id != m.id
    assert _replay(app, stolen).get("/profile").status_code == 302


def test_new_users_get_distinct_session_tokens(conn):
    a = create_user(conn, "alice", "Blue-Falcon-42!")
    b = create_user(conn, "bob", "Green-Otter-17!")
    assert a.session_token and b.session_token and a.session_token != b.session_token


def test_password_change_and_rotate_change_token(conn):
    from users import rotate_session_token
    u = create_user(conn, "gary", "Green-Otter-17!")
    change_password(conn, u.id, "Green-Otter-17!", "Blue-Falcon-42!")
    from users import get_user
    after_change = get_user(conn, u.id).session_token
    assert after_change != u.session_token
    assert rotate_session_token(conn, u.id) != after_change


def test_expired_csrf_token_gives_friendly_redirect(tmp_path):
    from app import create_app
    a = create_app({"TESTING": True, "DATABASE": tmp_path / "c.db", "SECRET_KEY": "t", "WTF_CSRF_ENABLED": True})
    c = a.test_client()
    r = c.post("/login", data={"username": "x", "password": "y"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")
    assert b"session expired" in c.get("/login").data.lower()

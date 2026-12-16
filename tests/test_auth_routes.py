from urllib.parse import parse_qs, urlparse


def test_register_weak_password_rejected(client):
    r = client.post("/register", data={"username": "newbie", "password": "password123", "confirm": "password123"})
    assert r.status_code == 200 and b"commonly used" in r.data


def test_register_mismatch_rejected(client):
    r = client.post("/register", data={"username": "newbie", "password": "Blue-Falcon-42!", "confirm": "Blue-Falcon-42?"})
    assert b"do not match" in r.data


def test_register_success_logs_in_as_guest(client):
    r = client.post("/register", data={"username": "newbie", "password": "Blue-Falcon-42!", "confirm": "Blue-Falcon-42!"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/profile")
    assert b"guest" in client.get("/profile").data


def test_login_failure_message_is_generic(client, make_user):
    make_user("gary", "Green-Otter-17!")
    for u, p in [("gary", "wrong"), ("nobody", "Green-Otter-17!")]:
        r = client.post("/login", data={"username": u, "password": p})
        assert b"Invalid username or password." in r.data


def test_profile_requires_login(client):
    r = client.get("/profile")
    loc = urlparse(r.headers["Location"])
    assert r.status_code == 302 and loc.path == "/login"
    assert parse_qs(loc.query)["next"] == ["/profile"]


def test_next_param_offsite_ignored(client, make_user):
    make_user("gary", "Green-Otter-17!")
    r = client.post("/login?next=https://evil.example/x", data={"username": "gary", "password": "Green-Otter-17!"})
    assert r.headers["Location"].endswith("/profile")


def test_next_param_same_site_followed(client, make_user):
    make_user("gary", "Green-Otter-17!")
    r = client.post("/login?next=/profile/password", data={"username": "gary", "password": "Green-Otter-17!"})
    assert r.headers["Location"].endswith("/profile/password")


def test_logout_clears_session(client, make_user, login):
    make_user("gary", "Green-Otter-17!"); login(client, "gary", "Green-Otter-17!")
    client.post("/logout")
    assert client.get("/profile").status_code == 302


def test_disabled_user_logged_out_next_request(client, make_user, login, set_disabled_direct):
    u = make_user("gary", "Green-Otter-17!"); login(client, "gary", "Green-Otter-17!")
    assert client.get("/profile").status_code == 200
    set_disabled_direct(u.id)
    assert client.get("/profile").status_code == 302


def test_change_password_wrong_current(client, make_user, login):
    make_user("gary", "Green-Otter-17!"); login(client, "gary", "Green-Otter-17!")
    r = client.post("/profile/password", data={"current": "x", "new": "Blue-Falcon-42!", "confirm": "Blue-Falcon-42!"})
    assert b"Current password" in r.data


def test_strength_api(client):
    r = client.post("/api/password-strength", json={"password": "password123", "username": ""})
    assert r.get_json()["score"] == 0 and r.get_json()["acceptable"] is False


def test_csrf_enforced(tmp_path):
    """A form posted without a CSRF token is refused, even with correct credentials."""
    import db as dbmod
    from app import create_app
    from users import create_user
    a = create_app({"TESTING": True, "DATABASE": tmp_path / "c.db", "SECRET_KEY": "t", "WTF_CSRF_ENABLED": True})
    conn = dbmod.connect(tmp_path / "c.db"); create_user(conn, "gary", "Green-Otter-17!"); conn.close()
    c = a.test_client()
    c.post("/login", data={"username": "gary", "password": "Green-Otter-17!"})
    assert c.get("/profile").status_code == 302


def test_security_config(app):
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert app.config["PERMANENT_SESSION_LIFETIME"].total_seconds() == 1800
    assert app.debug is False

import pytest

import db


@pytest.fixture
def conn():
    c = db.connect(":memory:")
    db.init_schema(c)
    yield c
    c.close()


@pytest.fixture
def guest_user(conn):
    from users import create_user
    return create_user(conn, "gary", "Green-Otter-17!")


# ---- Flask app fixtures (Tasks 4-5) ----

@pytest.fixture
def app(tmp_path):
    from app import create_app
    return create_app({
        "TESTING": True,
        "DATABASE": tmp_path / "t.db",
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test",
    })


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def make_user(app):
    from users import create_user

    def _make(username, password, role="guest"):
        c = db.connect(app.config["DATABASE"])
        try:
            return create_user(c, username, password, role=role)
        finally:
            c.close()
    return _make


@pytest.fixture
def login():
    def _login(client, username, password):
        return client.post("/login", data={"username": username, "password": password})
    return _login


@pytest.fixture
def set_disabled_direct(app):
    def _disable(user_id):
        c = db.connect(app.config["DATABASE"])
        c.execute("UPDATE users SET disabled = 1 WHERE id = ?", (user_id,))
        c.commit()
        c.close()
    return _disable


@pytest.fixture
def db_rows(app):
    def _rows(sql):
        c = db.connect(app.config["DATABASE"])
        try:
            return [tuple(r) for r in c.execute(sql).fetchall()]
        finally:
            c.close()
    return _rows

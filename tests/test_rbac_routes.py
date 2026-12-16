def test_guest_denied_staff_area_and_logged(client, make_user, login, db_rows):
    make_user("gary", "Green-Otter-17!"); login(client, "gary", "Green-Otter-17!")
    r = client.get("/staff")
    assert r.status_code == 403 and b"view_staff_area" in r.data
    assert db_rows("SELECT path, username FROM access_log") == [("/staff", "gary")]


def test_staff_sees_staff_area_but_not_admin(client, make_user, login):
    make_user("sam", "Green-Otter-17!", role="staff"); login(client, "sam", "Green-Otter-17!")
    assert client.get("/staff").status_code == 200
    assert client.get("/admin/users").status_code == 403


def test_admin_lists_users(client, make_user, login):
    make_user("alice", "Blue-Falcon-42!", role="admin"); make_user("gary", "Green-Otter-17!")
    login(client, "alice", "Blue-Falcon-42!")
    r = client.get("/admin/users")
    assert r.status_code == 200 and b"gary" in r.data


def test_promotion_takes_effect_without_relogin(app, make_user, login):
    admin, guest = app.test_client(), app.test_client()
    make_user("alice", "Blue-Falcon-42!", role="admin"); g = make_user("gary", "Green-Otter-17!")
    login(admin, "alice", "Blue-Falcon-42!"); login(guest, "gary", "Green-Otter-17!")
    assert guest.get("/staff").status_code == 403
    admin.post(f"/admin/users/{g.id}/role", data={"role": "staff"})
    assert guest.get("/staff").status_code == 200


def test_admin_cannot_demote_self_via_ui(client, make_user, login):
    a = make_user("alice", "Blue-Falcon-42!", role="admin"); login(client, "alice", "Blue-Falcon-42!")
    r = client.post(f"/admin/users/{a.id}/role", data={"role": "guest"}, follow_redirects=True)
    assert b"own account" in r.data and client.get("/admin/users").status_code == 200


def test_admin_disable_and_delete(client, make_user, login, db_rows):
    make_user("alice", "Blue-Falcon-42!", role="admin"); g = make_user("gary", "Green-Otter-17!")
    login(client, "alice", "Blue-Falcon-42!")
    client.post(f"/admin/users/{g.id}/toggle")
    assert db_rows(f"SELECT disabled FROM users WHERE id = {g.id}") == [(1,)]
    client.post(f"/admin/users/{g.id}/delete")
    assert db_rows(f"SELECT COUNT(*) FROM users WHERE id = {g.id}") == [(0,)]


def test_access_log_page_shows_denials(client, make_user, login):
    make_user("alice", "Blue-Falcon-42!", role="admin"); make_user("gary", "Green-Otter-17!")
    login(client, "gary", "Green-Otter-17!"); client.get("/admin/users"); client.post("/logout")
    login(client, "alice", "Blue-Falcon-42!")
    r = client.get("/admin/access-log")
    assert b"/admin/users" in r.data and b"gary" in r.data


def test_anonymous_redirected_not_logged(client, db_rows):
    assert client.get("/admin/users").status_code == 302
    assert db_rows("SELECT COUNT(*) FROM access_log") == [(0,)]


def test_guest_cannot_post_admin_actions(client, make_user, login, db_rows):
    a = make_user("alice", "Blue-Falcon-42!", role="admin"); make_user("gary", "Green-Otter-17!")
    login(client, "gary", "Green-Otter-17!")
    assert client.post(f"/admin/users/{a.id}/delete").status_code == 403
    assert db_rows(f"SELECT COUNT(*) FROM users WHERE id = {a.id}") == [(1,)]

from rbac import can, list_denied, log_denied


def test_permission_matrix():
    assert can("guest", "view_profile") and not can("guest", "view_staff_area")
    assert can("staff", "view_staff_area") and not can("staff", "manage_users")
    assert can("admin", "manage_users") and can("admin", "view_access_log")


def test_unknown_permission_or_role_denied():
    assert not can("admin", "launch_missiles")
    assert not can("superuser", "view_profile")


def test_log_denied_records_and_lists_newest_first(conn, guest_user):
    log_denied(conn, guest_user, "GET", "/staff", "view_staff_area")
    log_denied(conn, guest_user, "GET", "/admin/users", "manage_users")
    rows = list_denied(conn)
    assert [r["path"] for r in rows] == ["/admin/users", "/staff"]
    assert rows[0]["username"] == "gary" and rows[0]["role"] == "guest"


def test_log_denied_anonymous(conn):
    log_denied(conn, None, "GET", "/staff", "view_staff_area")
    assert list_denied(conn)[0]["username"] is None

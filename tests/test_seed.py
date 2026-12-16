from seed import DEMO_USERS, seed
from users import authenticate, list_users


def test_seed_is_idempotent_and_logins_work(conn):
    assert len(seed(conn)) == 3
    assert seed(conn) == []
    assert len(list_users(conn)) == 3
    for name, pw, role in DEMO_USERS:
        assert authenticate(conn, name, pw).role == role

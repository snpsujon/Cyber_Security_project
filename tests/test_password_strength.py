from password_strength import check_password, LABELS


def test_common_password_scores_zero():
    r = check_password("password123")
    assert r.score == 0 and "common" in r.failed and r.acceptable is False
    assert r.crack_time == "instantly"


def test_common_check_is_case_insensitive():
    assert "common" in check_password("PassWord123").failed


def test_too_short():
    r = check_password("Aa1!")
    assert r.score == 0 and "too_short" in r.failed and not r.acceptable


def test_too_long_utf8():
    r = check_password("é" * 37)  # 74 bytes in UTF-8
    assert "too_long" in r.failed and r.score == 0 and not r.acceptable


def test_strong_mixed_password_acceptable():
    r = check_password("Tr0ub4dor&3")
    assert r.score == 3 and r.label == "Strong" and r.acceptable
    assert r.failed == []


def test_long_passphrase_acceptable_despite_missing_classes():
    r = check_password("correct horse battery staple")
    assert r.score == 4 and r.acceptable
    assert "no_upper" in r.failed and "no_digit" in r.failed


def test_sequence_lowers_score():
    r = check_password("abcdefgh")
    assert "sequence" in r.failed and r.score == 1


def test_repeated_run_is_sequence():
    assert "sequence" in check_password("Xyaaaa9!q").failed


def test_contains_username_not_acceptable():
    r = check_password("Alice2026!Secure", username="alice")
    assert "contains_username" in r.failed and not r.acceptable


def test_short_username_ignored():
    assert "contains_username" not in check_password("Bo!x9Lk2pQ", username="bo").failed


def test_feedback_one_line_per_failed_rule():
    r = check_password("abcdefgh")
    assert len(r.feedback) == len(r.failed) and all(isinstance(f, str) and f for f in r.feedback)


def test_label_matches_score():
    r = check_password("Tr0ub4dor&3")
    assert r.label == LABELS[r.score]

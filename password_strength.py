"""Password strength checker (course project 2).

Scores a password from 0 (Very Weak) to 4 (Very Strong), explains every rule
it fails in plain English, and estimates how long an offline attacker would
need to guess it. The server always uses this module as the final authority;
the live meter in the browser only calls it through the API.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

MIN_LENGTH = 8
MAX_BYTES = 72  # bcrypt only uses the first 72 bytes of a password
MIN_ACCEPTABLE_SCORE = 3
LABELS = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]

# An offline attacker with a GPU rig, guessing against a fast hash.
GUESSES_PER_SECOND = 1e10

_COMMON_FILE = Path(__file__).parent / "data" / "common_passwords.txt"
COMMON_PASSWORDS = frozenset(
    line.strip().lower()
    for line in _COMMON_FILE.read_text(encoding="utf-8").splitlines()
    if line.strip()
)

FEEDBACK = {
    "too_short": f"Use at least {MIN_LENGTH} characters.",
    "too_long": f"Keep it under {MAX_BYTES} bytes (bcrypt ignores anything longer).",
    "no_lower": "Add a lowercase letter.",
    "no_upper": "Add an uppercase letter.",
    "no_digit": "Add a number.",
    "no_symbol": "Add a symbol such as ! ? # or a space.",
    "common": "This password is in the list of commonly used passwords.",
    "contains_username": "Don't include your username in your password.",
    "sequence": "Avoid runs like 'aaaa', 'abcd' or '1234'.",
}

# Rules that force the score to 0, and rules that block registration outright.
_FATAL = {"too_short", "too_long", "common"}
_BLOCKING = {"too_short", "too_long", "common", "contains_username"}


@dataclass(frozen=True)
class StrengthResult:
    score: int
    label: str
    failed: list[str] = field(default_factory=list)
    feedback: list[str] = field(default_factory=list)
    entropy_bits: float = 0.0
    crack_time: str = "instantly"
    acceptable: bool = False


def _has_sequence(password: str, run: int = 4) -> bool:
    """True for 4+ identical chars, or 4+ consecutive letters/digits (up or down)."""
    for i in range(len(password) - run + 1):
        chunk = password[i : i + run]
        if len(set(chunk)) == 1:
            return True
        same_kind = chunk.isdigit() or (chunk.isascii() and chunk.isalpha())
        if not same_kind:
            continue
        codes = [ord(c) for c in chunk.lower()]
        steps = {b - a for a, b in zip(codes, codes[1:])}
        if steps == {1} or steps == {-1}:
            return True
    return False


def _pool_size(password: str) -> int:
    pool = 0
    if any(c.islower() and c.isascii() for c in password):
        pool += 26
    if any(c.isupper() and c.isascii() for c in password):
        pool += 26
    if any(c.isdigit() and c.isascii() for c in password):
        pool += 10
    if any(not (c.isascii() and c.isalnum()) for c in password):
        pool += 33
    return max(pool, 1)


def _format_crack_time(seconds: float) -> str:
    if seconds < 1:
        return "less than a second"
    for limit, size, unit in (
        (60, 1, "seconds"),
        (3600, 60, "minutes"),
        (86400, 3600, "hours"),
        (31_557_600, 86400, "days"),
        (31_557_600 * 100, 31_557_600, "years"),
    ):
        if seconds < limit:
            return f"{int(seconds // size)} {unit}"
    return "centuries"


def check_password(password: str, username: str = "") -> StrengthResult:
    failed: list[str] = []

    if len(password) < MIN_LENGTH:
        failed.append("too_short")
    if len(password.encode("utf-8")) > MAX_BYTES:
        failed.append("too_long")
    if not any(c.islower() and c.isascii() for c in password):
        failed.append("no_lower")
    if not any(c.isupper() and c.isascii() for c in password):
        failed.append("no_upper")
    if not any(c.isdigit() and c.isascii() for c in password):
        failed.append("no_digit")
    if all(c.isascii() and c.isalnum() for c in password):
        failed.append("no_symbol")
    if password.lower() in COMMON_PASSWORDS:
        failed.append("common")
    if len(username) >= 3 and username.lower() in password.lower():
        failed.append("contains_username")
    if _has_sequence(password):
        failed.append("sequence")

    bits = len(password) * math.log2(_pool_size(password))

    if _FATAL & set(failed):
        score = 0
    else:
        score = 1 if bits < 36 else 2 if bits < 60 else 3 if bits < 80 else 4
        score -= ("contains_username" in failed) + ("sequence" in failed)
        score = max(score, 0)

    if score == 0:
        crack_time = "instantly"
    else:
        crack_time = _format_crack_time(2 ** (bits - 1) / GUESSES_PER_SECOND)

    return StrengthResult(
        score=score,
        label=LABELS[score],
        failed=failed,
        feedback=[FEEDBACK[rule] for rule in failed],
        entropy_bits=round(bits, 1),
        crack_time=crack_time,
        acceptable=score >= MIN_ACCEPTABLE_SCORE and not (_BLOCKING & set(failed)),
    )

"""Scripted demo against the running portal.

1. Start the app first:   python seed.py   then   python app.py
2. In a second terminal:  python demo/run_demo.py

Shows the three security concepts in action, using real HTTP requests
(with real CSRF tokens) like a browser would.
"""
from __future__ import annotations

import html
import os
import re
import sys

import requests

BASE = "http://127.0.0.1:5001"
GREEN, RED, AMBER, BOLD, RESET = "\033[92m", "\033[91m", "\033[93m", "\033[1m", "\033[0m"
os.system("")  # turns on ANSI colours in the Windows console

TOKEN_RE = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')


def token(session: requests.Session, path: str) -> str:
    page = session.get(BASE + path, timeout=5)
    match = TOKEN_RE.search(page.text)
    if not match:
        sys.exit(f"{RED}Could not find a CSRF token on {path}{RESET}")
    return match.group(1)


def login(username: str, password: str) -> requests.Session:
    s = requests.Session()
    r = s.post(
        BASE + "/login",
        data={"csrf_token": token(s, "/login"), "username": username, "password": password},
        allow_redirects=False,
        timeout=5,
    )
    if r.status_code != 302:
        sys.exit(f"{RED}Login as {username} failed - did you run seed.py?{RESET}")
    return s


def fail(message: str) -> None:
    print(f"{RED}UNEXPECTED: {message}{RESET}")
    sys.exit(1)


def step1_weak_password() -> None:
    print(f"\n{BOLD}Step 1 - Password strength checker (project 2){RESET}")
    print("  Registering 'demo_user' with the password 'password123' ...")
    s = requests.Session()
    r = s.post(
        BASE + "/register",
        data={"csrf_token": token(s, "/register"), "username": "demo_user",
              "password": "password123", "confirm": "password123"},
        allow_redirects=False,
        timeout=5,
    )
    if r.status_code != 200 or "commonly used" not in r.text:
        fail("weak password was not rejected")
    print(f"  {RED}REJECTED: weak password{RESET}")
    block = r.text.split("Rejected:", 1)[1].split("</div>", 1)[0]
    for line in re.findall(r"<li>(.*?)</li>", block):
        print(f"    - {html.unescape(line)}")


def step2_guest_blocked() -> None:
    print(f"\n{BOLD}Step 2 - Authentication + role-based access control (projects 1 and 5){RESET}")
    print("  Logging in as gary (guest) and opening /admin/users ...")
    s = login("gary", "Red-Panda-88!x")
    r = s.get(BASE + "/admin/users", timeout=5)
    if r.status_code != 403:
        fail(f"expected 403, got {r.status_code}")
    print(f"  {AMBER}BLOCKED (403): guest cannot manage_users{RESET}")


def step3_admin_sees_log() -> None:
    print(f"\n{BOLD}Step 3 - The admin reviews the security access log{RESET}")
    print("  Logging in as alice (admin) and opening /admin/access-log ...")
    s = login("alice", "Blue-Falcon-42!")
    r = s.get(BASE + "/admin/access-log", timeout=5)
    if r.status_code != 200 or "gary" not in r.text or "/admin/users" not in r.text:
        fail("the denied attempt is not in the access log")
    print(f"  {GREEN}LOGGED: gary was denied /admin/users{RESET}")


def main() -> None:
    try:
        requests.get(BASE + "/login", timeout=3)
    except requests.ConnectionError:
        sys.exit(f"{RED}The portal is not running. Start it with:  python seed.py  then  python app.py{RESET}")
    step1_weak_password()
    step2_guest_blocked()
    step3_admin_sees_log()
    print(f"\n{GREEN}{BOLD}Demo complete: all three security controls behaved as expected.{RESET}\n")


if __name__ == "__main__":
    main()

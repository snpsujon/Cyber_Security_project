# Project A: Secure Login Portal

A company staff portal that combines three security course projects:

| Course project | Where you see it |
|---|---|
| **1. User authentication** | Register / log in / log out. Passwords are stored only as salted **bcrypt** hashes. |
| **2. Password strength checker** | A live strength meter on the register page. Weak passwords are refused, with reasons. |
| **5. Role-based access control** | Guest, Staff and Admin roles grant permissions. Pages check permissions, and every denied attempt is logged. |

## Setup (once)

**Windows (PowerShell):**
```powershell
cd A_secure_login_portal
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

**macOS / Linux:**
```bash
cd A_secure_login_portal
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Requires Python 3.10 or newer. Everything works offline after this step:
Bootstrap is served from the installed package, not from a CDN.

## Run

```powershell
.venv\Scripts\python seed.py     # creates the demo accounts (safe to re-run)
.venv\Scripts\python app.py      # starts the portal
```

Open **http://127.0.0.1:5001**.

## Demo accounts

| Username | Password | Role |
|---|---|---|
| alice | `Blue-Falcon-42!` | admin |
| sam | `Green-Otter-17!` | staff |
| gary | `Red-Panda-88!x` | guest |

## 5-minute demo

**Scripted version.** With the app running, open a second terminal and run:
```powershell
.venv\Scripts\python demo\run_demo.py
```
It registers with a weak password and gets refused. It then opens an Admin page as a Guest and is blocked. Finally it shows that the blocked attempt appeared in the Admin's access log.

**In the browser:**
1. **Weak password refused.** Go to *Register* and type `password123`. The meter turns red ("Very Weak"), and the reasons are listed, including "commonly used". Submitting is refused by the server too. Then try `Tr0ub4dor&3`: the meter turns green ("Strong").
2. **Hashing.** Point out that the database stores `$2b$12$...` bcrypt hashes, never passwords. A wrong username and a wrong password give the *same* message, so attackers can't find valid usernames.
3. **Access denied.** Log in as **gary** (guest). The *Profile* page lists which permissions the guest role has. Type `http://127.0.0.1:5001/admin/users` in the address bar to get **403 Access denied**.
4. **It was logged.** Log out, then log in as **alice** (admin) and open *Access log*. Gary's attempt is there, marked DENIED.
5. **Roles change instantly.** In *Users*, set gary's role to **staff**. In gary's browser, the *Staff area* now opens without logging in again, because the role is re-checked on every request.
6. **Safety guard.** Try to demote alice herself. It is refused, because the portal can never lose its last admin.

## How it works

| File | Security concept |
|---|---|
| `password_strength.py` | Password policy: length, character types, common-password list, username check, `abcd`/`1111` runs. Computes a 0–4 score, entropy and an estimated crack time. |
| `users.py` | bcrypt hashing, login, same timing for unknown users, the 72-byte limit, and the last-admin guard. |
| `rbac.py` | The roles → permissions table, `can(role, permission)`, and the denied-access log. |
| `app.py` | Thin web layer. The `permission_required(...)` and `login_required` decorators, session security, and safe redirects. |
| `forms.py` | Web forms. Each carries a hidden **CSRF token**. |
| `db.py` | SQLite schema. Every query is parameterised (no SQL injection). |
| `static/strength.js` | Live meter. It asks the server, so browser and server use identical rules. |
| `seed.py`, `demo/run_demo.py` | Demo accounts and the scripted demo. |

**Other protections built in:**

| Protection | What it does |
|---|---|
| CSRF tokens on every form | Another website can't submit forms using your login. |
| `HttpOnly` + `SameSite=Lax` session cookie | Page scripts can't read the login cookie, and other sites can't send it along with their requests. |
| 30-minute idle timeout | An unattended login doesn't stay open. |
| New session on login | Blocks session fixation, where an attacker plants a session ID before you log in. |
| Per-user session token | Logging out or changing your password ends **every** copy of your login cookie, including a stolen one. User IDs are never reused, so a deleted user's cookie can't open a new account. |
| Friendly expired-form message | A form left open too long asks you to retry instead of showing a raw error. |
| Open-redirect protection on `?next=` | A login link can't send you to an outside site afterwards, including tricks with hidden tab/newline characters or backslashes. |
| Random secret key in `instance/secret.key` | Created on first run and never committed to git. |
| Debug mode off | Error pages don't reveal code or settings. |

## Tests

```powershell
.venv\Scripts\python -m pytest -v
```

## Using a bigger common-password list

`data/common_passwords.txt` holds about 300 well-known passwords, one per line,
in lowercase. To use a larger list, such as the 10k most-common list from the
SecLists project, replace the file with one in the same format. No code changes
are needed.

> **Upgrading from an earlier version:** delete `instance/portal.db` and run `seed.py` again (the user table gained a `session_token` column).

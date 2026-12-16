"""Secure Login Portal - the Flask web layer.

Routes stay thin: all security decisions are made in users.py,
password_strength.py and rbac.py. Run with:  python app.py
"""
from __future__ import annotations

import hmac
import secrets
from datetime import timedelta
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit

from flask import (Flask, current_app, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from flask_bootstrap import Bootstrap5
from flask_wtf.csrf import CSRFError, CSRFProtect

import db
import users
from forms import (ActionForm, ChangePasswordForm, LoginForm, RegisterForm,
                   RoleForm)
from password_strength import check_password
from rbac import PERMISSIONS, can, list_denied, log_denied

csrf = CSRFProtect()
bootstrap = Bootstrap5()


# ---------------------------------------------------------------- helpers

def get_db():
    if "db" not in g:
        g.db = db.connect(current_app.config["DATABASE"])
    return g.db


def current_user() -> users.User | None:
    """Re-read the user from the database on every request, so a role change
    or a disabled account takes effect immediately, not at next login."""
    if "user" in g:
        return g.user
    user = None
    user_id = session.get("user_id")
    if user_id is not None:
        user = users.get_user(get_db(), user_id)
        token = session.get("token", "")
        # The cookie must carry the user's *current* session token. Logout and
        # password changes replace the token, so copies of old cookies stop working.
        if user is None or user.disabled or not hmac.compare_digest(token, user.session_token):
            session.clear()
            user = None
    g.user = user
    return user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def permission_required(permission: str):
    """Allow the view only if the user's role grants `permission`.
    Anonymous users go to the login page; logged-in users without the
    permission get a 403 page and the attempt is written to the access log."""
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            user = current_user()
            if not can(user.role, permission):
                log_denied(get_db(), user, request.method, request.path, permission)
                return render_template("403.html", permission=permission), 403
            return view(*args, **kwargs)
        return wrapped
    return decorator


def _safe_next(target: str | None) -> str:
    """Only follow same-site relative paths (blocks open redirects).

    Browsers silently drop tabs/newlines and treat a backslash like '/', so
    '/<TAB>/evil.com' would become '//evil.com'. Reject any control character,
    space or backslash, then insist there is no scheme and no host."""
    if (
        target
        and target.startswith("/")
        and not any(ord(c) <= 0x20 or c in ("\\", "\x7f") for c in target)
        and not target.startswith("//")
    ):
        parts = urlsplit(target)
        if not parts.scheme and not parts.netloc:
            return target
    return url_for("profile")


def _start_session(user: users.User) -> None:
    session.clear()  # new session on login: defeats session fixation
    session["user_id"] = user.id
    session["token"] = user.session_token
    session.permanent = True  # expires after PERMANENT_SESSION_LIFETIME idle


def _load_secret_key(instance: Path) -> str:
    key_file = instance / "secret.key"
    if not key_file.exists():
        key_file.write_text(secrets.token_hex(32), encoding="utf-8")
    return key_file.read_text(encoding="utf-8").strip()


# ---------------------------------------------------------------- app factory

def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    instance = Path(app.instance_path)
    instance.mkdir(parents=True, exist_ok=True)

    app.config.update(
        DATABASE=instance / "portal.db",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        BOOTSTRAP_SERVE_LOCAL=True,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = _load_secret_key(instance)

    csrf.init_app(app)
    bootstrap.init_app(app)

    conn = db.connect(app.config["DATABASE"])
    db.init_schema(conn)
    conn.close()

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    @app.errorhandler(CSRFError)
    def csrf_error(_err):
        flash("Your session expired or the form was out of date. Please try again.", "warning")
        target = request.path if request.method == "POST" and request.path != "/logout" else "/login"
        return redirect(_safe_next(target) if target != "/login" else url_for("login"))

    @app.context_processor
    def inject_user():
        return {"user": current_user(), "can": can}

    register_routes(app)
    return app


# ---------------------------------------------------------------- routes

def register_routes(app: Flask) -> None:

    @app.get("/")
    def index():
        return redirect(url_for("profile") if current_user() else url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        form = RegisterForm()
        strength = None
        if form.validate_on_submit():
            try:
                user = users.create_user(get_db(), form.username.data.strip(), form.password.data)
            except users.UserError as e:
                strength = e.strength
                flash(str(e), "danger")
            else:
                _start_session(user)
                flash("Account created. Welcome!", "success")
                return redirect(url_for("profile"))
        return render_template("register.html", form=form, strength=strength)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        form = LoginForm()
        if form.validate_on_submit():
            user = users.authenticate(get_db(), form.username.data.strip(), form.password.data)
            if user is None:
                flash("Invalid username or password.", "danger")
            else:
                _start_session(user)
                return redirect(_safe_next(request.args.get("next")))
        return render_template("login.html", form=form)

    @app.post("/logout")
    def logout():
        user = current_user()
        if user is not None:
            users.rotate_session_token(get_db(), user.id)  # old cookie copies die too
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    @app.get("/profile")
    @login_required
    def profile():
        user = current_user()
        granted = [p for p in PERMISSIONS if can(user.role, p)]
        return render_template("profile.html", granted=granted)

    @app.route("/profile/password", methods=["GET", "POST"])
    @login_required
    def change_password():
        form = ChangePasswordForm()
        strength = None
        if form.validate_on_submit():
            try:
                users.change_password(get_db(), current_user().id, form.current.data, form.new.data)
            except users.UserError as e:
                strength = e.strength
                flash(str(e), "danger")
            else:
                # The token changed, so every other session is now logged out.
                # Keep this device logged in with the new token.
                _start_session(users.get_user(get_db(), current_user().id))
                flash("Password changed. Any other sessions have been logged out.", "success")
                return redirect(url_for("profile"))
        return render_template("change_password.html", form=form, strength=strength)

    @app.post("/api/password-strength")
    def password_strength_api():
        data = request.get_json(silent=True) or {}
        result = check_password(str(data.get("password", "")), str(data.get("username", "")))
        return jsonify(
            score=result.score,
            label=result.label,
            feedback=result.feedback,
            crack_time=result.crack_time,
            acceptable=result.acceptable,
        )

    # ------------------------------------------------ role-protected pages

    @app.get("/staff")
    @permission_required("view_staff_area")
    def staff():
        reports = [
            {"team": "Support", "tickets": 128, "resolved": 119, "status": "On track"},
            {"team": "Sales", "tickets": 54, "resolved": 41, "status": "Behind"},
            {"team": "Engineering", "tickets": 87, "resolved": 85, "status": "On track"},
        ]
        return render_template("staff.html", reports=reports)

    @app.get("/admin/users")
    @permission_required("manage_users")
    def admin_users():
        return render_template("admin_users.html", users=users.list_users(get_db()))

    def _admin_action(action, success_message):
        if ActionForm().validate_on_submit():
            try:
                action()
            except users.UserError as e:
                flash(str(e), "danger")
            else:
                flash(success_message, "success")
        else:
            flash("Request rejected (missing or invalid form token).", "danger")
        return redirect(url_for("admin_users"))

    @app.post("/admin/users/<int:user_id>/role")
    @permission_required("manage_users")
    def admin_set_role(user_id):
        form = RoleForm()
        if not form.validate_on_submit():
            flash("Invalid role.", "danger")
            return redirect(url_for("admin_users"))
        return _admin_action(
            lambda: users.set_role(get_db(), current_user().id, user_id, form.role.data),
            f"Role changed to {form.role.data}.",
        )

    @app.post("/admin/users/<int:user_id>/toggle")
    @permission_required("manage_users")
    def admin_toggle(user_id):
        target = users.get_user(get_db(), user_id)
        if target is None:
            flash("User not found.", "danger")
            return redirect(url_for("admin_users"))
        new_state = not target.disabled
        return _admin_action(
            lambda: users.set_disabled(get_db(), current_user().id, user_id, new_state),
            f"{target.username} {'disabled' if new_state else 'enabled'}.",
        )

    @app.post("/admin/users/<int:user_id>/delete")
    @permission_required("manage_users")
    def admin_delete(user_id):
        return _admin_action(
            lambda: users.delete_user(get_db(), current_user().id, user_id),
            "User deleted.",
        )

    @app.get("/admin/access-log")
    @permission_required("view_access_log")
    def access_log():
        return render_template("access_log.html", rows=list_denied(get_db()))


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5001, debug=False)

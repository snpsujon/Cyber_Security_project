"""Web forms. Flask-WTF adds a hidden CSRF token to every one of them."""
from flask_wtf import FlaskForm
from wtforms import PasswordField, SelectField, StringField
from wtforms.validators import DataRequired, EqualTo

from rbac import ROLES


class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    confirm = PasswordField(
        "Confirm password",
        validators=[DataRequired(), EqualTo("password", message="Passwords do not match.")],
    )


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])


class ChangePasswordForm(FlaskForm):
    current = PasswordField("Current password", validators=[DataRequired()])
    new = PasswordField("New password", validators=[DataRequired()])
    confirm = PasswordField(
        "Confirm new password",
        validators=[DataRequired(), EqualTo("new", message="Passwords do not match.")],
    )


class ActionForm(FlaskForm):
    """An empty form: just carries the CSRF token for button-only POSTs."""


class RoleForm(FlaskForm):
    role = SelectField("Role", choices=list(ROLES))

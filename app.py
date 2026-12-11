import os
import secrets
from datetime import timedelta
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from database import (
    create_user,
    get_user_by_id,
    get_user_by_username,
    init_db,
    update_user_2fa,
)
from security import (
    generate_qr_data_uri,
    generate_totp_secret,
    hash_password,
    validate_registration,
    verify_password,
    verify_totp_code,
)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))

# Hardened session cookie settings
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)


def get_csrf_token() -> str:
    """Return the active per-session CSRF token, creating one if absent."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def validate_csrf() -> None:
    """Abort with 403 if the submitted form CSRF token does not match the session."""
    session_token = session.get("csrf_token", "")
    form_token = request.form.get("csrf_token", "")
    if not session_token or not secrets.compare_digest(session_token, form_token):
        abort(403, description="Invalid CSRF token.")


@app.context_processor
def inject_csrf():
    return {"csrf_token": get_csrf_token}


@app.after_request
def add_security_headers(response):
    """Apply baseline HTTP security headers to every response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def login_required(view):
    """Restrict routes to authenticated users with an active session."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        validate_csrf()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        errors = validate_registration(username, email, password)
        if errors:
            for err in errors:
                flash(err, "error")
            return render_template("register.html", username=username, email=email)

        pw_hash = hash_password(password)
        if not create_user(username, email, pw_hash):
            flash("Username or email is already registered.", "error")
            return render_template("register.html", username=username, email=email)

        flash("Account created successfully. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        validate_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = get_user_by_username(username)
        if not user or not verify_password(user["password_hash"], password):
            # Generic error prevents attackers from enumerating valid usernames
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username)

        # Clear existing session before elevating privilege (prevents session fixation)
        session.clear()

        if user["two_fa_enabled"]:
            session["pending_2fa_user_id"] = user["id"]
            return redirect(url_for("verify_2fa"))

        session["user_id"] = user["id"]
        session.permanent = True
        flash("Logged in successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    pending_user_id = session.get("pending_2fa_user_id")
    if not pending_user_id:
        return redirect(url_for("login"))

    user = get_user_by_id(pending_user_id)
    if not user:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":
        validate_csrf()
        code = request.form.get("code", "")
        if verify_totp_code(user["totp_secret"], code):
            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True
            flash("Two-factor authentication verified.", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid or expired 6-digit code. Please try again.", "error")

    return render_template("verify_2fa.html")


@app.route("/dashboard")
@login_required
def dashboard():
    user = get_user_by_id(session["user_id"])
    if not user:
        session.clear()
        return redirect(url_for("login"))

    qr_data_uri = None
    setup_secret = None
    if not user["two_fa_enabled"]:
        setup_secret = session.get("setup_totp_secret") or generate_totp_secret()
        session["setup_totp_secret"] = setup_secret
        qr_data_uri = generate_qr_data_uri(user["username"], setup_secret)

    return render_template(
        "dashboard.html",
        user=user,
        setup_secret=setup_secret,
        qr_data_uri=qr_data_uri,
    )


@app.route("/enable-2fa", methods=["POST"])
@login_required
def enable_2fa():
    validate_csrf()
    setup_secret = session.get("setup_totp_secret")
    code = request.form.get("code", "")

    if not setup_secret or not verify_totp_code(setup_secret, code):
        flash("Invalid verification code. 2FA was not enabled.", "error")
        return redirect(url_for("dashboard"))

    update_user_2fa(session["user_id"], setup_secret, enabled=True)
    session.pop("setup_totp_secret", None)
    flash("Two-Factor Authentication (2FA) is now enabled.", "success")
    return redirect(url_for("dashboard"))


@app.route("/disable-2fa", methods=["POST"])
@login_required
def disable_2fa():
    validate_csrf()
    password = request.form.get("password", "")
    user = get_user_by_id(session["user_id"])

    if not user or not verify_password(user["password_hash"], password):
        flash("Incorrect password. 2FA remains enabled.", "error")
        return redirect(url_for("dashboard"))

    update_user_2fa(user["id"], None, enabled=False)
    flash("Two-Factor Authentication (2FA) has been disabled.", "success")
    return redirect(url_for("dashboard"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    validate_csrf()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
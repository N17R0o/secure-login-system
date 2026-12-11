# Secure Login System

A Flask web application implementing secure user registration, authentication, session management, input validation, SQL injection protection, CSRF protection, and optional TOTP Two-Factor Authentication (2FA).

## Security Controls Implemented
- **Password Hashing:** Uses **Argon2id** (`argon2-cffi`) with automatic per-password random salts.
- **SQL Injection Defense:** All SQLite database queries use parameterized placeholders (`?`).
- **Input Validation:** Enforces strict regex validation on usernames, emails, and password complexity.
- **Session & CSRF Protection:** Configures `HttpOnly` and `SameSite=Lax` cookies, clears sessions on login/logout to prevent session fixation, and validates per-session CSRF tokens on all POST forms.
- **Two-Factor Authentication (2FA):** Supports TOTP (RFC 6238) via `pyotp` with QR code onboarding for Google Authenticator or Authy.

## Setup & Run

```bash
pip install -r requirements.txt
python app.py
import base64
import io
import re

import pyotp
import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from qrcode.image.svg import SvgPathImage

# Uses Argon2id with OWASP-aligned memory, time, and parallelism defaults
_ph = PasswordHasher()

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id with a unique random salt."""
    return _ph.hash(password)


def verify_password(stored_hash: str, candidate_password: str) -> bool:
    """Verify a password against its stored Argon2id hash."""
    try:
        return _ph.verify(stored_hash, candidate_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def validate_registration(username: str, email: str, password: str) -> list[str]:
    """Validate username, email, and password strength rules."""
    errors = []

    if not USERNAME_RE.match(username):
        errors.append("Username must be 3–30 characters using only letters, numbers, and underscores.")

    if not EMAIL_RE.match(email) or len(email) > 120:
        errors.append("Enter a valid email address.")

    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include a lowercase letter.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include an uppercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must include a number.")
    if not re.search(r"[^a-zA-Z0-9]", password):
        errors.append("Password must include a special character.")

    return errors


def generate_totp_secret() -> str:
    """Generate a random Base32 TOTP secret key for 2FA."""
    return pyotp.random_base32()


def verify_totp_code(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code with a +/- 30-second clock drift window."""
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    return pyotp.TOTP(secret).verify(cleaned, valid_window=1)


def generate_qr_data_uri(username: str, secret: str, issuer: str = "SecureLoginApp") -> str:
    """Build an inline SVG data URI for scanning the TOTP secret with an authenticator app."""
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)
    img = qrcode.make(uri, image_factory=SvgPathImage)
    buffer = io.BytesIO()
    img.save(buffer)
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"
import os
import sqlite3

DB_PATH = "/tmp/users.db" if os.environ.get("VERCEL") else "users.db"

def get_connection(db_path: str = DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection returning dictionary-like Row objects."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str = DB_PATH) -> None:
    """Create the users table if it does not already exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                totp_secret TEXT,
                two_fa_enabled INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()


def create_user(username: str, email: str, password_hash: str, db_path: str = DB_PATH) -> bool:
    """Insert a new user safely. Returns False if username or email already exists."""
    try:
        with get_connection(db_path) as conn:
            conn.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, password_hash),
            )
            conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def get_user_by_username(username: str, db_path: str = DB_PATH):
    """Fetch a user record by username using a parameterized query."""
    with get_connection(db_path) as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()


def get_user_by_id(user_id: int, db_path: str = DB_PATH):
    """Fetch a user record by ID."""
    with get_connection(db_path) as conn:
        return conn.execute(
            "SELECT * FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()


def update_user_2fa(
    user_id: int,
    totp_secret: str | None,
    enabled: bool,
    db_path: str = DB_PATH,
) -> None:
    """Enable or disable TOTP 2FA for a user."""
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE users SET totp_secret = ?, two_fa_enabled = ? WHERE id = ?",
            (totp_secret, 1 if enabled else 0, user_id),
        )
        conn.commit()
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from urllib.parse import parse_qsl

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DATABASE_PATH", BASE_DIR / "portal.sqlite3"))
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
INIT_DATA_MAX_AGE = int(os.getenv("INIT_DATA_MAX_AGE", "86400"))
SESSION_TTL = int(os.getenv("SESSION_TTL", str(30 * 24 * 60 * 60)))

app = FastAPI(title="PORTAL Telegram Mini App API", version="0.2.0")


def db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                telegram_id INTEGER PRIMARY KEY,
                first_name TEXT NOT NULL,
                last_name TEXT,
                username TEXT,
                language_code TEXT,
                is_premium INTEGER NOT NULL DEFAULT 0,
                photo_url TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                telegram_id INTEGER NOT NULL REFERENCES users(telegram_id),
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at)")


@app.on_event("startup")
def on_startup():
    init_db()


class TelegramAuthRequest(BaseModel):
    init_data: str


def validate_telegram_init_data(init_data: str) -> dict:
    if not BOT_TOKEN:
        raise HTTPException(status_code=503, detail="BOT_TOKEN روی سرور تنظیم نشده است.")
    if not init_data or len(init_data) > 10000:
        raise HTTPException(status_code=400, detail="داده ورود نامعتبر است.")
    try:
        pairs = parse_qsl(init_data, keep_blank_values=True, strict_parsing=True)
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError("duplicate fields")
        received_hash = data.pop("hash")
        check_string = "\n".join(f"{key}={value}" for key, value in sorted(data.items()))
        secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
        expected_hash = hmac.new(secret_key, check_string.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_hash, received_hash):
            raise ValueError("signature mismatch")
        auth_date = int(data["auth_date"])
        now = int(time.time())
        if auth_date > now + 60 or now - auth_date > INIT_DATA_MAX_AGE:
            raise ValueError("expired initData")
        user = json.loads(data["user"])
        if not isinstance(user, dict) or not user.get("id"):
            raise ValueError("missing user")
        return user
    except (KeyError, ValueError, TypeError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="امضای ورود تلگرام معتبر نیست یا منقضی شده است.")


def public_user(row):
    return {
        "telegram_id": row["telegram_id"],
        "first_name": row["first_name"],
        "last_name": row["last_name"],
        "username": row["username"],
        "language_code": row["language_code"],
        "is_premium": bool(row["is_premium"]),
        "photo_url": row["photo_url"],
    }


@app.post("/api/auth/telegram")
def telegram_auth(body: TelegramAuthRequest):
    user = validate_telegram_init_data(body.init_data)
    now = int(time.time())
    telegram_id = int(user["id"])
    with db() as conn:
        conn.execute("""
            INSERT INTO users (telegram_id, first_name, last_name, username, language_code,
                               is_premium, photo_url, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(telegram_id) DO UPDATE SET
                first_name=excluded.first_name, last_name=excluded.last_name,
                username=excluded.username, language_code=excluded.language_code,
                is_premium=excluded.is_premium, photo_url=excluded.photo_url,
                updated_at=excluded.updated_at
        """, (
            telegram_id, str(user.get("first_name", ""))[:128],
            str(user.get("last_name", ""))[:128] or None,
            str(user.get("username", ""))[:64] or None,
            str(user.get("language_code", ""))[:16] or None,
            1 if user.get("is_premium") else 0,
            str(user.get("photo_url", ""))[:2048] or None, now, now
        ))
        raw_token = secrets.token_urlsafe(48)
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        conn.execute(
            "INSERT INTO sessions(token_hash, telegram_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
            (token_hash, telegram_id, now + SESSION_TTL, now)
        )
        row = conn.execute("SELECT * FROM users WHERE telegram_id=?", (telegram_id,)).fetchone()
    return {"session_token": raw_token, "user": public_user(row)}


def get_authenticated_user(authorization: str | None):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="نشست ورود پیدا نشد.")
    token = authorization[7:].strip()
    if not token or len(token) > 256:
        raise HTTPException(status_code=401, detail="نشست ورود نامعتبر است.")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = int(time.time())
    with db() as conn:
        row = conn.execute("""
            SELECT users.* FROM sessions JOIN users ON users.telegram_id=sessions.telegram_id
            WHERE sessions.token_hash=? AND sessions.expires_at>?
        """, (token_hash, now)).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="نشست منقضی شده است.")
    return public_user(row)


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    return {"user": get_authenticated_user(authorization)}


@app.post("/api/logout")
def logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        token_hash = hashlib.sha256(authorization[7:].strip().encode()).hexdigest()
        with db() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
    return {"ok": True}


@app.get("/api/health")
def health():
    return {"ok": True, "service": "PORTAL"}


@app.get("/")
def index():
    return FileResponse(BASE_DIR / "index.html")

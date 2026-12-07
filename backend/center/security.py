import hashlib
import hmac
import os
import secrets

from cryptography.fernet import Fernet
from fastapi import HTTPException, Request
from sqlalchemy import select

from .db import DATA, DB, Session, User, now

key_path = DATA / "vault.key"
if not key_path.exists():
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(Fernet.generate_key())
vault = Fernet(key_path.read_bytes())

PERMISSIONS = {
    "Captain": ["*"],
    "Developer": ["read", "network", "scripts", "workflows", "flags", "notes", "tasks", "patches"],
    "Defense": ["read", "services", "scripts", "patches", "notes", "tasks"],
    "Analyst": ["read", "traffic", "flags", "notes", "tasks"],
    "Observer": ["read"],
}


def password_hash(value):
    salt = secrets.token_hex(16)
    return salt + ":" + hashlib.pbkdf2_hmac("sha256", value.encode(), salt.encode(), 600_000).hex()


def password_ok(value, encoded):
    salt, expected = encoded.split(":")
    actual = hashlib.pbkdf2_hmac("sha256", value.encode(), salt.encode(), 600_000).hex()
    return hmac.compare_digest(actual, expected)


def bootstrap():
    with DB.begin() as db:
        if db.scalar(select(User).limit(1)):
            return
        password = os.getenv("CENTER_ADMIN_PASSWORD")
        if not password:
            password = secrets.token_urlsafe(24)
            path = DATA / "bootstrap-password"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(password)
        if len(password) < 12:
            raise RuntimeError("CENTER_ADMIN_PASSWORD requires at least 12 characters")
        db.add(User(name="captain", password=password_hash(password), role="Captain"))


def encrypt(value):
    return vault.encrypt(value.encode()).decode()


def decrypt(value):
    return vault.decrypt(value.encode()).decode()


def user_for_token(token):
    with DB() as db:
        sess = db.get(Session, hashlib.sha256(token.encode()).hexdigest()) if token else None
        if not sess or sess.expires < now():
            raise HTTPException(401, "Authentication required")
        user = db.get(User, sess.user_id)
        if not user:
            raise HTTPException(401, "Session invalid")
        return user


def current_user(request: Request):
    return user_for_token(request.cookies.get("center_session", ""))


def allowed(user, permission):
    with DB() as db:
        from .db import Document

        role = db.scalar(select(Document).where(Document.kind == "roles", Document.name == user.role))
        perms = role.body.get("permissions", []) if role else PERMISSIONS.get(user.role, [])
    return "*" in perms or permission in perms


def require(permission):
    def dependency(request: Request):
        user = current_user(request)
        if not allowed(user, permission):
            raise HTTPException(403, f"Permission required: {permission}")
        return user

    return dependency

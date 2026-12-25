import hashlib
import hmac
import os
import secrets
import sqlite3
import time
import jwt

from contextlib import closing
from pathlib import Path
from typing import Literal

from fastapi import HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse

from pydantic import BaseModel, Field, SecretStr, StrictBool

from starlette.concurrency import run_in_threadpool


# ==========================================
# CONFIGURATION
# ==========================================

DB = (
    Path(os.environ["LOCALAPPDATA"])
    / "SentinelX-users.sqlite3"
)

KEY = secrets.token_bytes(32)

TTL = 1800

Role = Literal[
    "analyst",
    "manager",
    "admin"
]


# ==========================================
# PASSWORD HASHING
# ==========================================

def digest(password, salt):

    return hashlib.scrypt(
        password.encode(),
        salt=salt,
        n=131072,
        r=8,
        p=1,
        maxmem=268435456
    )


# ==========================================
# DATABASE INITIALISATION AND MIGRATION
# ==========================================

def initialise_database():

    with closing(sqlite3.connect(DB)) as db, db:

        db.execute("BEGIN IMMEDIATE")
        
        db.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                sid TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                expires INTEGER NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                at INTEGER NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                name TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                salt BLOB NOT NULL,
                hash BLOB NOT NULL
            )
        """)

        columns = {
            row[1]
            for row in db.execute(
                "PRAGMA table_info(users)"
            )
        }

        if "enabled" not in columns:

            db.execute("""
                ALTER TABLE users
                ADD COLUMN enabled
                INTEGER NOT NULL DEFAULT 1
            """)

        if "version" not in columns:

            db.execute("""
                ALTER TABLE users
                ADD COLUMN version
                INTEGER NOT NULL DEFAULT 0
            """)


# ==========================================
# USER LOOKUP
# ==========================================

def reserve(name):

    with closing(sqlite3.connect(DB)) as db, db:

        db.execute("BEGIN IMMEDIATE")

        now = int(time.time())

        db.execute(
            "DELETE FROM login_attempts WHERE at <= ?",
            (now - 60,)
        )

        db.execute(
            "DELETE FROM sessions WHERE expires <= ?",
            (now,)
        )

        rows = db.execute(
            "SELECT name, at FROM login_attempts ORDER BY at"
        ).fetchall()

        own = [
            at for user, at in rows
            if user == name
        ]

        waits = [0]

        if len(own) >= 5:
            waits.append(own[0] + 60 - now)

        if len(rows) >= 20:
            waits.append(rows[0][1] + 60 - now)

        if max(waits):
            return None, max(waits)

        attempt = db.execute(
            """
            INSERT INTO login_attempts(name, at)
            VALUES (?, ?)
            """,
            (name, now)
        ).lastrowid

        return attempt, 0


def session_user(name, sid):

    with closing(sqlite3.connect(DB)) as db:

        return db.execute(
            """
            SELECT u.role, u.version
            FROM users u
            JOIN sessions s ON s.name = u.name
            WHERE u.enabled = 1
            AND u.name = ?
            AND s.sid = ?
            AND s.expires > ?
            """,
            (name, sid, int(time.time()))
        ).fetchone()

def lookup(name):

    with closing(sqlite3.connect(DB)) as db:

        return db.execute(
            """
            SELECT role, salt, hash, version
            FROM users
            WHERE name = ?
            AND enabled = 1
            """,
            (name,)
        ).fetchone()


# ==========================================
# REQUEST MODELS
# ==========================================

class Login(BaseModel):

    username: str = Field(
        min_length=1,
        max_length=60
    )

    password: SecretStr


class Create(Login):

    role: Role


class Change(BaseModel):

    username: str

    version: int = Field(ge=0)

    role: Role

    enabled: StrictBool


# ==========================================
# ADMIN PERMISSION CHECK
# ==========================================

def admin(request, db):

    if (
        request.state.role != "admin"

        or not db.execute(
            """
            SELECT 1
            FROM users
            WHERE name = ?
            AND role = 'admin'
            AND enabled = 1
            AND version = ?
            """,
            (
                request.state.user,
                request.state.version
            )
        ).fetchone()
    ):

        raise HTTPException(
            status_code=403,
            detail="Administrator access required"
        )


# ==========================================
# INSTALL AUTHENTICATION
# ==========================================

def install_auth(app):

    initialise_database()

    def error(code):

        return JSONResponse(
            {
                "detail": (
                    "Sign in required"
                    if code == 401
                    else "Access denied"
                )
            },
            status_code=code,
            headers={
                "Cache-Control": "no-store"
            }
        )


    # ======================================
    # AUTHENTICATION MIDDLEWARE
    # ======================================

    @app.middleware("http")
    async def guard(request, call_next):

        host = request.headers.get(
            "host",
            ""
        )

        port = request.scope["server"][1]

        if host not in (
            f"127.0.0.1:{port}",
            f"localhost:{port}"
        ):

            return error(403)

        if request.method not in ("GET", "HEAD"):

            if (
                request.headers.get("origin")
                != "http://" + host
            ):

                return error(403)

        path = request.url.path

        if (
            request.method,
            path
        ) != ("POST", "/session"):

            try:

                claims = jwt.decode(
                    request.cookies.get(
                        f"sx_{port}",
                        ""
                    ),
                    KEY,
                    algorithms=["HS256"],
                    options={
"require": [
    "sub",
    "exp",
    "v",
    "jti"
]
}
                )

                name = claims["sub"]

                row = await run_in_threadpool(
                    session_user,
                    name,
                    claims["jti"]
                )
                if (
                    not row
                    or row[1] != claims["v"]                    or row[0] not in (
                        "admin",
                        "manager",
                        "analyst"
                    )
                ):

                    raise jwt.InvalidTokenError()

            except jwt.InvalidTokenError:

                if (
                    path == "/"
                    and request.method == "GET"
                ):

                    return FileResponse(
                        Path(__file__).with_name(
                            "login.html"
                        ),
                        headers={
                            "Cache-Control": "no-store"
                        }
                    )

                return error(401)

            request.state.user = name

            request.state.role = row[0]

            request.state.version = row[1]
            request.state.sid = claims["jti"]

        response = await call_next(request)

        response.headers["Cache-Control"] = (
            "no-store"
        )

        return response


    # ======================================
    # LOGIN
    # ======================================

    @app.post("/session")
    def login(data: Login, request: Request):

        name = data.username.strip().lower()

        request.state.audit_target = name

        password = data.password.get_secret_value()

        attempt, wait = reserve(name)

        if wait:

            return JSONResponse(
                {"detail": "Too many login attempts"},
                status_code=429,
                headers={
                    "Retry-After": str(wait)
                }
            )

        if not 1 <= len(password) <= 128:
            return error(401)

        row = lookup(name)

        candidate = digest(
            password,
            row[1] if row else bytes(16)
        )

        if not row or not hmac.compare_digest(
            candidate,
            row[2]
        ):
            return error(401)

        sid = secrets.token_urlsafe(32)

        expires = int(time.time()) + TTL

        with closing(sqlite3.connect(DB)) as db, db:

            db.execute(
                "DELETE FROM login_attempts WHERE id=?",
                (attempt,)
            )

            db.execute(
                """
                INSERT INTO sessions(sid, name, expires)
                VALUES (?, ?, ?)
                """,
                (sid, name, expires)
            )

        token = jwt.encode(
            {
                "sub": name,
                "v": row[3],
                "exp": expires,
                "jti": sid
            },
            KEY,
            algorithm="HS256"
        )

        response = JSONResponse({
            "message": "Login successful",
            "username": name,
            "role": row[0]
        })

        response.set_cookie(
            f"sx_{request.url.port}",
            token,
            max_age=TTL,
            httponly=True,
            samesite="strict"
        )

        return response

    # ======================================
    # CURRENT USER
    # ======================================

    @app.get("/api/me")
    def me(request: Request):

        return {
            "username": request.state.user,
            "role": request.state.role
        }


    # ======================================
    # LOGOUT
    # ======================================

    @app.post("/logout")
    def logout(request: Request):

        with closing(sqlite3.connect(DB)) as db, db:

            db.execute(
                "DELETE FROM sessions WHERE sid=?",
                (request.state.sid,)
            )

        response = JSONResponse({
            "message": "Logged out"
        })

        response.delete_cookie(
            f"sx_{request.url.port}"
        )

        return response
    # ======================================
    # LIST REGISTERED USERS
    # ======================================

    @app.get("/api/admin/users")
    def users(request: Request):

        with closing(sqlite3.connect(DB)) as db:

            admin(request, db)

            return [
                {
                    "username": name,
                    "role": role,
                    "enabled": bool(enabled),
                    "version": version
                }

                for name, role, enabled, version
                in db.execute(
                    """
                    SELECT name, role, enabled, version
                    FROM users
                    ORDER BY name
                    """
                )
            ]


    # ======================================
    # CREATE NEW USER
    # ======================================

    @app.post("/api/admin/users", status_code=201)
    def create(data: Create, request: Request):

        if request.state.role != "admin":

            return error(403)

        name = data.username.strip().lower()

        password = data.password.get_secret_value()

        if (
            not name
            or not name.isprintable()
            or not 15 <= len(password) <= 128
        ):

            raise HTTPException(
                status_code=422,
                detail=(
                    "Enter a valid username and a "
                    "password of 15-128 characters."
                )
            )
        request.state.audit_target = name

        request.state.audit_details = data.role
        salt = secrets.token_bytes(16)

        hashed = digest(password, salt)

        with closing(sqlite3.connect(DB)) as db, db:

            db.execute("BEGIN IMMEDIATE")

            admin(request, db)

            try:

                db.execute(
                    """
                    INSERT INTO users
                    (name, role, salt, hash)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        name,
                        data.role,
                        salt,
                        hashed
                    )
                )

            except sqlite3.IntegrityError:

                raise HTTPException(
                    status_code=409,
                    detail="Username already exists"
                )

        return {
            "created": name
        }


    # ======================================
    # UPDATE ROLE AND ACCOUNT STATUS
    # ======================================

    @app.put("/api/admin/users")
    def change(data: Change, request: Request):

        with closing(sqlite3.connect(DB)) as db, db:

            db.execute("BEGIN IMMEDIATE")

            admin(request, db)
            
            request.state.audit_target = data.username

            request.state.audit_details = (
                f"{data.role}, enabled={data.enabled}"
            )
            request.state.audit_target = data.username

            request.state.audit_details = (
                f"{data.role}, enabled={data.enabled}"
            )
            
            if data.username == request.state.user:

                raise HTTPException(
                    status_code=403,
                    detail=(
                        "You cannot change "
                        "your own account."
                    )
                )

            cursor = db.execute(
                """
                UPDATE users
                SET role = ?,
                    enabled = ?,
                    version = version + 1
                WHERE name = ?
                AND version = ?
                """,
                (
                    data.role,
                    data.enabled,
                    data.username,
                    data.version
                )
            )

            if cursor.rowcount != 1:

                raise HTTPException(
                    status_code=409,
                    detail=(
                        "Account changed or missing. "
                        "Refresh the list."
                    )
                )

        return {
            "updated": data.username
        }
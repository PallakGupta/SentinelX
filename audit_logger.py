import logging
import os
import sqlite3

from contextlib import closing
from pathlib import Path

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool


# ==========================================
# AUDIT DATABASE
# ==========================================

AUDIT = (
    Path(os.environ["LOCALAPPDATA"])
    / "SentinelX-audit.sqlite3"
)


# ==========================================
# MONITORED SECURITY ACTIVITIES
# ==========================================

ACTIONS = {

    ("GET", "/api/incidents/{ticket}/report"):
        "Export industrial incident report",

    ("POST", "/api/incidents/start"):
        "Start incident exercise",

    ("POST", "/api/incidents/{ticket}"):
        "Update incident",

    ("POST", "/session"):
        "Login",

    ("POST", "/logout"):
        "Logout",

    ("POST", "/api/admin/users"):
        "Create user",

    ("PUT", "/api/admin/users"):
        "Update user",

    ("GET", "/api/admin/users"):
        "List users",

    ("PUT", "/api/reviews/{event_id}"):
        "Save review",

    ("GET", "/api/report/{alert_id}"):
        "Generate PDF"

}


# ==========================================
# WRITE AUDIT RECORD
# ==========================================

def write_event(values):

    with closing(
        sqlite3.connect(AUDIT, timeout=2)
    ) as db, db:

        db.execute(

            """
            INSERT INTO audit
            (
                port,
                actor,
                action,
                target,
                details,
                status
            )

            VALUES (?, ?, ?, ?, ?, ?)
            """,

            values
        )


# ==========================================
# INSTALL AUDIT SYSTEM
# ==========================================

def install_audit(app):

    with closing(
        sqlite3.connect(AUDIT)
    ) as db, db:

        db.execute("""

            CREATE TABLE IF NOT EXISTS audit (

                id INTEGER PRIMARY KEY,

                utc TEXT DEFAULT CURRENT_TIMESTAMP,

                port INTEGER,

                actor TEXT,

                action TEXT,

                target TEXT,

                details TEXT,

                status INTEGER

            )

        """)


    # ======================================
    # SECURITY AUDIT MIDDLEWARE
    # ======================================

    @app.middleware("http")
    async def record(request, call_next):

        status = 500

        try:

            response = await call_next(request)

            status = response.status_code

            return response

        finally:

            path = getattr(

                request.scope.get("route"),

                "path",

                request.url.path

            )

            action = ACTIONS.get(
                (request.method, path)
            )

            if action:

                state = request.state

                actor = getattr(

                    state,

                    "user",

                    "Anonymous"

                )

                if action == "Login" and status == 200:

                    actor = getattr(

                        state,

                        "audit_target",

                        "Unknown"

                    )

                params = request.path_params

                target = getattr(

                    state,

                    "audit_target",

                    params.get(

                        "event_id",

                        params.get(
                            "alert_id",
                            "-"
                        )

                    )

                )

                values = (

                    request.scope["server"][1],

                    actor,

                    action,

                    str(target)[:60],

                    getattr(
                        state,
                        "audit_details",
                        ""
                    ),

                    status

                )

                try:

                    await run_in_threadpool(

                        write_event,

                        values

                    )

                except sqlite3.Error:

                    logging.exception(
                        "SentinelX audit write failed"
                    )


    # ======================================
    # ADMIN AUDIT LOG ENDPOINT
    # ======================================

    @app.get("/api/admin/audit")
    def audit_log(request: Request):

        if getattr(
            request.state,
            "role",
            None
        ) != "admin":

            raise HTTPException(

                status_code=403,

                detail="Administrator access required"

            )

        with closing(
            sqlite3.connect(AUDIT)
        ) as db:

            db.row_factory = sqlite3.Row

            return [

                dict(row)

                for row in db.execute(

                    """
                    SELECT *
                    FROM audit
                    ORDER BY id DESC
                    LIMIT 100
                    """

                )

            ]
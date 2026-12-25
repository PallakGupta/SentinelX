import asyncio
import sqlite3

from contextlib import asynccontextmanager, closing, suppress
from datetime import date

from fastapi import HTTPException, Query


# ==========================================
# SECURITY EVENT DATABASE
# ==========================================

def archive(db, rows):

    with closing(sqlite3.connect(db)) as conn, conn:

        # Create security event table

        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (

                host TEXT NOT NULL,

                record_id TEXT NOT NULL,

                time TEXT NOT NULL,

                account TEXT,

                ip TEXT,

                result TEXT,

                event TEXT,

                logon TEXT,

                PRIMARY KEY (
                    host,
                    record_id,
                    time
                )

            )
        """)

        # Improve timestamp search performance

        conn.execute("""
            CREATE INDEX IF NOT EXISTS by_time
            ON events(time)
        """)

        # Insert events without creating duplicates

        conn.executemany("""

            INSERT INTO events VALUES (

                :host,

                :id,

                :time,

                :user,

                :ip,

                :result,

                :event,

                :logon

            )

            ON CONFLICT(
                host,
                record_id,
                time
            )

            DO NOTHING

        """, rows)

        return conn.total_changes


# ==========================================
# BACKGROUND EVENT COLLECTION
# ==========================================

def install_history(app, folder, read_snapshot):

    db = folder / "SentinelX-history.sqlite3"

    source = folder / "SentinelX-logins.xml"


    # Synchronise Windows logs with database

    def sync(previous):

        stamp = source.stat().st_mtime_ns

        if stamp == previous:

            return previous

        rows = read_snapshot(

            source.read_text(
                encoding="utf-8-sig"
            )

        )

        if not rows:

            raise ValueError("Empty snapshot")

        added = archive(db, rows)

        print(
            f"[HISTORY] {len(rows)} read | "
            f"{added} new"
        )

        return stamp


    # Check for updated snapshots every 10 seconds

    async def watch(stamp):

        while True:

            await asyncio.sleep(10)

            try:

                stamp = await asyncio.to_thread(
                    sync,
                    stamp
                )

            except Exception as exc:

                print(
                    "[HISTORY] Retry in 10s:",
                    type(exc).__name__
                )


    # Preserve existing application lifecycle

    original = app.router.lifespan_context


    @asynccontextmanager
    async def lifespan(server):

        async with original(server) as state:

            await asyncio.to_thread(
                archive,
                db,
                []
            )

            task = asyncio.create_task(
                watch(None)
            )

            try:

                yield state

            finally:

                task.cancel()

                with suppress(asyncio.CancelledError):

                    await task


    app.router.lifespan_context = lifespan


    # ==========================================
    # HISTORICAL EVENTS API
    # ==========================================

    @app.get("/api/history")
    def history(

        start: date | None = None,

        end: date | None = None,

        account: str = "",

        result: str = "all",

        limit: int = Query(20, ge=1, le=500),

        offset: int = Query(0, ge=0),

        snapshot: int | None = Query(None, ge=0)

    ):

        if start and end and start > end:

            raise HTTPException(
                400,
                "Start must be on or before end"
            )

        if result not in ("all", "success", "failure"):

            raise HTTPException(
                400,
                "Invalid result"
            )

        with closing(sqlite3.connect(db)) as conn:

            conn.row_factory = sqlite3.Row

            conn.execute("BEGIN")

            # Keep pagination consistent
            # while new events are collected

            if snapshot is None:

                snapshot = conn.execute(

                    """
                    SELECT COALESCE(MAX(rowid), 0)
                    FROM events
                    """

                ).fetchone()[0]

            # Dynamic search filters

            where = """

                FROM events

                WHERE rowid <= ?

                AND time BETWEEN ? AND ?

                AND instr(
                    lower(account),
                    lower(?)
                ) > 0

                AND (
                    ? = 'all'
                    OR result = ?
                )

            """

            args = (

                snapshot,

                f"{start or date.min}T00:00:00Z",

                f"{end or date.max}T23:59:59Z",

                account.strip(),

                result,

                result

            )

            # Historical statistics

            stats = conn.execute("""

                SELECT

                    COUNT(*) AS total,

                    COUNT(
                        CASE
                            WHEN result='success'
                            THEN 1
                        END
                    ) AS successful,

                    COUNT(
                        CASE
                            WHEN result='failure'
                            THEN 1
                        END
                    ) AS failed

            """ + where, args).fetchone()

            # Retrieve historical security events

            rows = conn.execute("""

                SELECT

                    host,

                    record_id AS id,

                    time,

                    account AS user,

                    ip,

                    result,

                    event,

                    logon

            """ + where + """

                ORDER BY time DESC, rowid DESC

                LIMIT ? OFFSET ?

            """, (*args, limit, offset))

            return {

                **dict(stats),

                "snapshot": snapshot,

                "events": [

                    dict(row)

                    for row in rows

                ]

            }
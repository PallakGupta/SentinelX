import sqlite3
import json
import http.client

from datetime import datetime, timedelta, timezone
from contextlib import closing
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field


MODEL = "qwen2.5:3b"


# ==========================================
# CHAT REQUEST
# ==========================================

class ChatRequest(BaseModel):

    question: str = Field(
        min_length=1,
        max_length=500
    )

    previous_hours: int | None = Field(
        default=None,
        ge=1,
        le=720
    )

    previous_intent: str | None = None


# ==========================================
# SUPPORTED INVESTIGATION TYPES
# ==========================================

INTENTS = {

    "summary",

    "failed_logins",

    "successful_logins",

    "failed_accounts",

    "top_accounts",

    "logon_types",

    "source_ips",

    "remote_logins",

    "latest_events",

    "unknown"

}


# ==========================================
# LOCAL AI QUESTION INTERPRETATION
# ==========================================

def interpret_question(request):

    prompt = f"""
You classify questions for a SOC dashboard.

Choose exactly one intent:

summary: overall authentication statistics

failed_logins: number of failed attempts

successful_logins: number of successful attempts

failed_accounts: accounts with failed logins

top_accounts: most active accounts

logon_types: authentication type distribution

source_ips: most frequent source IP addresses

remote_logins: remote interactive logins

latest_events: latest authentication records

unknown: unsupported questions

Extract a time range in hours.

Examples:
last hour = 1
last 24 hours = 24
last 3 days = 72
last week = 168
all available records = 0
unspecified time = null

Previous intent:
{request.previous_intent}

Question:
{request.question}

Return only JSON in this format:

{{"intent":"summary","hours":24}}

Do not generate SQL.
"""

    connection = http.client.HTTPConnection(
        "127.0.0.1",
        11434,
        timeout=90
    )

    payload = {

        "model": MODEL,

        "stream": False,

        "format": "json",

        "messages": [

            {

                "role": "user",

                "content": prompt

            }

        ],

        "options": {

            "temperature": 0,

            "num_predict": 80,

            "num_ctx": 2048

        }

    }

    try:

        connection.request(

            "POST",

            "/api/chat",

            json.dumps(payload),

            {
                "Content-Type": "application/json"
            }

        )

        response = connection.getresponse()

        if response.status != 200:

            raise ValueError()

        data = json.load(response)

        if not data.get("done"):

            raise ValueError()

        output = json.loads(

            data["message"]["content"]

        )

        intent = output.get("intent")

        hours = output.get("hours")

        if intent not in INTENTS:

            intent = "unknown"

        if hours is None:

            hours = request.previous_hours or 0

        if (

            type(hours) is not int

            or hours < 0

            or hours > 720

        ):

            raise ValueError()

        return intent, hours

    except (

        OSError,

        ValueError,

        TypeError,

        KeyError,

        AttributeError,

        http.client.HTTPException

    ):

        raise HTTPException(

            status_code=503,

            detail=(
                "Unable to interpret question. "
                "Check Ollama or rephrase your question."
            )

        )

    finally:

        connection.close()


# ==========================================
# DATABASE INVESTIGATION ENGINE
# ==========================================

def investigate(db, intent, hours):

    if not db.exists():

        raise HTTPException(

            status_code=404,

            detail="Historical database unavailable."

        )

    now = datetime.now(timezone.utc)

    if hours:

        start = (

            now - timedelta(hours=hours)

        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        period = f"Last {hours} hours"

    else:

        start = "0001-01-01T00:00:00Z"

        period = "All archived events"

    end = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    bounds = (start, end)

    with closing(

        sqlite3.connect(
            db.as_uri() + "?mode=ro",
            uri=True
        )

    ) as conn:

        conn.row_factory = sqlite3.Row

        conn.execute("BEGIN")

        stats = conn.execute("""

            SELECT

                COUNT(*) AS total,

                COUNT(
                    CASE WHEN result='success'
                    THEN 1 END
                ) AS successful,

                COUNT(
                    CASE WHEN result='failure'
                    THEN 1 END
                ) AS failed

            FROM events

            WHERE time BETWEEN ? AND ?

        """, bounds).fetchone()

        total = stats["total"]

        successful = stats["successful"]

        failed = stats["failed"]

        records = []

        if intent == "summary":

            rate = (

                successful / total * 100

                if total else 0

            )

            answer = (

                f"Total authentication events: {total}\n"

                f"Successful logins: {successful}\n"

                f"Failed logins: {failed}\n"

                f"Success rate: {rate:.2f}%"

            )

        elif intent == "failed_logins":

            answer = (

                f"{failed} failed authentication "

                f"attempts were recorded out of "

                f"{total} authentication events."

            )

        elif intent == "successful_logins":

            answer = (

                f"{successful} successful authentication "

                f"events were recorded."

            )

        elif intent == "failed_accounts":

            rows = conn.execute("""

                SELECT

                    account,

                    COUNT(*) AS attempts

                FROM events

                WHERE time BETWEEN ? AND ?

                AND result = 'failure'

                AND account IS NOT NULL

                AND account != '-'

                GROUP BY account

                ORDER BY attempts DESC

                LIMIT 10

            """, bounds).fetchall()

            records = [dict(row) for row in rows]

            answer = (

                "Accounts with the most failed attempts:"

                if records else

                "No failed logins with identified accounts "
                "were found."

            )

        elif intent == "top_accounts":

            rows = conn.execute("""

                SELECT

                    account,

                    COUNT(*) AS events

                FROM events

                WHERE time BETWEEN ? AND ?

                AND account IS NOT NULL

                AND account != '-'

                GROUP BY account

                ORDER BY events DESC

                LIMIT 10

            """, bounds).fetchall()

            records = [dict(row) for row in rows]

            answer = "Most active accounts:"

        elif intent == "source_ips":

            rows = conn.execute("""

                SELECT

                    ip,

                    COUNT(*) AS events

                FROM events

                WHERE time BETWEEN ? AND ?

                AND ip IS NOT NULL

                AND ip NOT IN ('-', '')

                GROUP BY ip

                ORDER BY events DESC

                LIMIT 10

            """, bounds).fetchall()

            records = [dict(row) for row in rows]

            answer = (

                "Most frequent recorded source IP addresses:"

                if records else

                "No source IP addresses were recorded."

            )

        elif intent == "logon_types":

            rows = conn.execute("""

                SELECT

                    logon,

                    COUNT(*) AS events

                FROM events

                WHERE time BETWEEN ? AND ?

                GROUP BY logon

                ORDER BY events DESC

            """, bounds).fetchall()

            records = [dict(row) for row in rows]

            answer = "Authentication type distribution:"

        elif intent == "remote_logins":

            row = conn.execute("""

                SELECT COUNT(*) AS total

                FROM events

                WHERE time BETWEEN ? AND ?

                AND logon IN ('10', '12')

            """, bounds).fetchone()

            answer = (

                f"{row['total']} remote interactive "

                "authentication events were recorded."

            )

        elif intent == "latest_events":

            rows = conn.execute("""

                SELECT

                    record_id,

                    time,

                    account,

                    result,

                    event

                FROM events

                WHERE time BETWEEN ? AND ?

                ORDER BY time DESC

                LIMIT 10

            """, bounds).fetchall()

            records = [dict(row) for row in rows]

            answer = "Latest authentication events:"

        else:

            answer = (

                "I currently support authentication "
                "statistics, failed logins, active "
                "accounts, source IPs, logon types "
                "and recent events."

            )

        if total == 0 and intent != "unknown":

            answer = "No archived events in this period."

        return {

            "answer": answer,

            "intent": intent,

            "hours": hours,

            "period": period,

            "records": records,

            "total_events": total,

            "source": "SentinelX SQLite Archive",

            "model": MODEL

        }


# ==========================================
# CHAT API ENDPOINT
# ==========================================

def install_chat(app, folder):

    db = folder / "SentinelX-history.sqlite3"

    @app.post("/api/chat")

    def chat(request: ChatRequest):

        intent, hours = interpret_question(
            request
        )

        return investigate(

            db,

            intent,

            hours

        )
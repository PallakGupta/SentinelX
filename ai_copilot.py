import json
import http.client

from fastapi import HTTPException, Query
from detector import timestamp


MODEL = "qwen2.5:3b"


# ==========================================
# AI INVESTIGATION PRIORITISATION
# ==========================================

def prioritise(facts, checks):

    fallback = (
        checks,
        "Default investigation playbook"
    )

    if len(checks) < 2:
        return fallback

    payload = {

        "model": MODEL,

        "stream": False,

        "format": "json",

        "options": {

            "temperature": 0,

            "num_predict": 64,

            "num_ctx": 2048

        },

        "messages": [

            {

                "role": "user",

                "content": (

                    "You are a defensive SOC analyst. "

                    "Choose the most useful first "
                    "verification step for this login alert. "

                    "Use only the supplied checks. "

                    'Return only JSON like {"first": 1}. '

                    "Use a 1-based index. "

                    + json.dumps({

                        "facts": facts,

                        "checks": dict(
                            enumerate(checks, 1)
                        )

                    })

                )

            }

        ]

    }

    connection = http.client.HTTPConnection(

        "127.0.0.1",

        11434,

        timeout=90

    )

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
            return fallback

        data = json.load(response)

        # Reject incomplete AI responses

        if (
            not data.get("done")
            or data.get("done_reason") == "length"
        ):

            return fallback

        choice = json.loads(
            data["message"]["content"]
        )["first"]

        # Validate model output

        if (
            type(choice) is not int
            or not 1 <= choice <= len(checks)
        ):

            return fallback

        order = list(checks)

        order.insert(
            0,
            order.pop(choice - 1)
        )

        return (
            order,
            "First check suggested by " + MODEL
        )

    except (

        OSError,

        http.client.HTTPException,

        ValueError,

        TypeError,

        KeyError,

        AttributeError

    ):

        return fallback

    finally:

        connection.close()


# ==========================================
# INCIDENT ANALYSIS
# ==========================================

def analyse(alert):

    rows = alert["evidence"]

    failures = sum(

        event["result"] == "failure"

        for event in rows

    )

    successes = sum(

        event["result"] == "success"

        for event in rows

    )

    seconds = int(

        (

            timestamp(rows[-1])

            - timestamp(rows[0])

        ).total_seconds()

    )

    evidence = {

        "failed_attempts": failures,

        "successful_attempts": successes,

        "duration_seconds": seconds,

        "record_ids": [

            event["id"]

            for event in rows

        ],

        "same_account": len({

            event["user"] for event in rows

        }) == 1,

        "same_host": len({

            event["host"] for event in rows

        }) == 1,

        "same_known_ip": bool(

            rows[0].get("ip") not in (
                None, "", "-"
            )

            and len({

                event.get("ip")

                for event in rows

            }) == 1

        ),

        "final_result": rows[-1]["result"]

    }

    success = (

        evidence["final_result"] == "success"

    )

    sequence = (

        " followed by a successful login"

        if success else ""

    )

    mitre = alert.get("mitre") or {}

    checks = [

        step

        for step in mitre.get(
            "recommendations", []
        )

        if not step.lower().startswith(
            "escalate"
        )

    ]

    if not checks:

        checks = [

            "Verify the activity with the account owner.",

            "Review device authentication history."

        ]

    # Remove record identifiers from AI input

    facts = {

        key: value

        for key, value in evidence.items()

        if key != "record_ids"

    }

    steps, source = prioritise(
        facts,
        checks
    )

    # Generate evidence-grounded assessment

    lines = [

        "INCIDENT SUMMARY",

        (
            f"{failures} failed attempts"
            f"{sequence} over {seconds} seconds."
        ),

        "",

        "THREAT ASSESSMENT",

        (
            "Possible password guessing (T1110). "
            "Malicious intent remains unverified."
        ),

        "",

        "POSSIBLE FALSE POSITIVE",

        (
            "The legitimate user may have "
            "mistyped their password."
        ),

        "",

        "SUPPORTING EVIDENCE",

        "Record IDs: " + ", ".join(

            map(str, evidence["record_ids"])

        ),

        "",

        "INVESTIGATION PLAYBOOK",

        source

    ]

    lines.extend(

        f"{index}. {step}"

        for index, step in enumerate(
            steps, 1
        )

    )

    lines.extend([

        "",

        "ESCALATION CRITERIA",

        (
            "Escalate for review if the user "
            "denies the activity or additional "
            "evidence suggests account misuse."
        )

    ])

    return {

        "alert_id": alert["id"],

        "severity": alert.get("severity"),

        "model": MODEL,

        "evidence": evidence,

        "analysis": "\n".join(lines),

        "source": source,

        "human_review_required": True

    }


# ==========================================
# FASTAPI ENDPOINT
# ==========================================

def install_copilot(app, get_alerts):

    @app.post("/api/copilot/{alert_id}")
    def explain_alert(

        alert_id: str,

        threshold: int = Query(
            5,
            ge=1,
            le=10
        )

    ):

        for alert in get_alerts(threshold):

            if str(alert["id"]) == alert_id:

                return analyse(alert)

        raise HTTPException(

            404,

            "Alert changed. Refresh the dashboard."

        )
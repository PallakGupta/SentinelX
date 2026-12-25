import sqlite3
import time

from contextlib import closing
from statistics import mean


# ==========================================
# SLA CONFIGURATION IN MINUTES
# ==========================================

SLA = {

    "P1": (15, 60),

    "P2": (30, 240),

    "P3": (120, 1440)

}


# ==========================================
# DATABASE INITIALISATION
# ==========================================

def setup(db):

    db.row_factory = sqlite3.Row

    db.executescript("""

        CREATE TABLE IF NOT EXISTS tickets (

            id INTEGER PRIMARY KEY,

            scenario TEXT NOT NULL,

            asset TEXT NOT NULL,

            priority TEXT NOT NULL,

            score INTEGER NOT NULL,

            state TEXT NOT NULL DEFAULT 'New',

            owner TEXT,

            opened INTEGER NOT NULL,

            ack_due INTEGER NOT NULL,

            due INTEGER NOT NULL,

            ack INTEGER,

            resolved INTEGER,

            UNIQUE(scenario, asset)

        );


        CREATE TABLE IF NOT EXISTS history (

            id INTEGER PRIMARY KEY,

            ticket INTEGER NOT NULL,

            at INTEGER NOT NULL,

            actor TEXT NOT NULL,

            state TEXT NOT NULL,

            note TEXT NOT NULL

        );

    """)


# ==========================================
# AUTOMATIC INCIDENT CREATION
# ==========================================

def seed(
    db,
    rankings,
    scenario="plant-demo-01"
):

    with db:

        db.execute("BEGIN IMMEDIATE")

        now = int(time.time())

        for row in rankings:

            priority = row["priority"]

            if priority == "No alert":

                continue

            ack, fix = SLA[priority]

            cursor = db.execute(

                """
                INSERT INTO tickets
                (
                    scenario,
                    asset,
                    priority,
                    score,
                    opened,
                    ack_due,
                    due
                )

                VALUES (?, ?, ?, ?, ?, ?, ?)

                ON CONFLICT(scenario, asset)
                DO NOTHING
                """,

                (

                    scenario,

                    row["id"],

                    priority,

                    row["score"],

                    now,

                    now + ack * 60,

                    now + fix * 60

                )

            )


            if cursor.rowcount:

                db.execute(

                    """
                    INSERT INTO history
                    (
                        ticket,
                        at,
                        actor,
                        state,
                        note
                    )

                    VALUES (?, ?, 'System', 'New', ?)
                    """,

                    (

                        cursor.lastrowid,

                        now,

                        ", ".join(row["rules"])

                    )

                )


# ==========================================
# INCIDENT LIFECYCLE MANAGEMENT
# ==========================================

def transition(
    db,
    ticket,
    action,
    actor,
    role,
    note
):

    if (
        role not in ("analyst", "manager", "admin")
        or not actor.strip()
    ):

        raise PermissionError(
            "Invalid identity"
        )

    note = note.strip()

    if not 1 <= len(note) <= 1500:

        raise ValueError(
            "Enter a note of 1 to 1500 characters"
        )


    with db:

        db.execute("BEGIN IMMEDIATE")

        incident = db.execute(

            """
            SELECT *
            FROM tickets
            WHERE id = ?
            """,

            (ticket,)

        ).fetchone()


        if incident is None:

            raise LookupError(
                "Unknown ticket"
            )


        now = int(time.time())

        state = incident["state"]


        # ==================================
        # ACKNOWLEDGE INCIDENT
        # ==================================

        if action == "ack" and state == "New":

            db.execute(

                """
                UPDATE tickets

                SET owner = ?,
                    ack = ?

                WHERE id = ?
                """,

                (
                    actor,
                    now,
                    ticket
                )

            )

            state = "Acknowledged"


        # ==================================
        # ESCALATE INCIDENT
        # ==================================

        elif (
            action == "escalate"
            and state == "Acknowledged"
        ):

            if (
                role == "analyst"
                and actor != incident["owner"]
            ):

                raise PermissionError(
                    "Only the owner or a supervisor "
                    "can escalate"
                )

            state = "Escalated"


        # ==================================
        # RESOLVE INCIDENT
        # ==================================

        elif (
            action == "resolve"
            and state in (
                "Acknowledged",
                "Escalated"
            )
        ):

            if role == "analyst":

                raise PermissionError(
                    "Manager or admin required"
                )

            db.execute(

                """
                UPDATE tickets
                SET resolved = ?
                WHERE id = ?
                """,

                (
                    now,
                    ticket
                )

            )

            state = "Resolved"


        else:

            raise ValueError(
                "Invalid transition"
            )


        # Update incident state

        db.execute(

            """
            UPDATE tickets
            SET state = ?
            WHERE id = ?
            """,

            (
                state,
                ticket
            )

        )


        # Record investigation history

        db.execute(

            """
            INSERT INTO history
            (
                ticket,
                at,
                actor,
                state,
                note
            )

            VALUES (?, ?, ?, ?, ?)
            """,

            (
                ticket,
                now,
                actor,
                state,
                note
            )

        )


# ==========================================
# INCIDENT DASHBOARD AND SLA METRICS
# ==========================================

def dashboard(
    db,
    scenario="plant-demo-01"
):

    now = int(time.time())

    rows = [

        dict(row)

        for row in db.execute(

            """
            SELECT *
            FROM tickets

            WHERE scenario = ?

            ORDER BY score DESC, asset
            """,

            (scenario,)

        )

    ]


    for row in rows:

        row["code"] = f'INC-{row["id"]:04d}'


        for field, deadline in [

            ("ack", "ack_due"),

            ("resolved", "due")

        ]:

            end = (

                row[field]

                if row[field] is not None

                else now

            )

            row[field + "_remaining"] = (
                row[deadline] - end
            )


    # Calculate average response times

    def average(field):

        times = [

            row[field] - row["opened"]

            for row in rows

            if row[field] is not None

        ]

        return (

            round(mean(times), 1)

            if times

            else None

        )


    return {

        "tickets": rows,

        "mtta_seconds": average("ack"),

        "mttr_seconds": average("resolved")

    }


# ==========================================
# INCIDENT HISTORY
# ==========================================

def get_history(db, ticket):

    return [

        dict(row)

        for row in db.execute(

            """
            SELECT *
            FROM history

            WHERE ticket = ?

            ORDER BY id ASC
            """,

            (ticket,)

        )

    ]


# ==========================================
# LOCAL TEST
# ==========================================

if __name__ == "__main__":

    from ot_assets import ASSETS

    from ot_simulator import simulate_events

    from ot_detector import (
        detect_ot_alerts,
        correlate_demo
    )

    from risk_engine import rank_assets


    events = simulate_events()

    alerts = detect_ot_alerts(events)

    correlations = correlate_demo(alerts)


    rankings = rank_assets(
        ASSETS,
        alerts,
        correlations
    )


    # Temporary database for testing

    with closing(
        sqlite3.connect(":memory:")
    ) as db:

        setup(db)

        seed(db, rankings)

        # Verify duplicate prevention

        seed(db, rankings)

        data = dashboard(db)


        print("\nSentinelX Incident Management\n")

        print("=" * 65)


        for ticket in data["tickets"]:

            print(

                ticket["code"],

                "|",

                ticket["asset"],

                "|",

                ticket["priority"],

                "|",

                ticket["state"]

            )

            print(

                "Acknowledgement SLA:",

                SLA[ticket["priority"]][0],

                "minutes"

            )

            print(

                "Resolution SLA:",

                SLA[ticket["priority"]][1],

                "minutes"

            )

            print("-" * 65)


        print(
            "\nTotal incidents:",
            len(data["tickets"])
        )


        # Test incident lifecycle

        transition(

            db,

            1,

            "ack",

            "analyst01",

            "analyst",

            "Incident acknowledged. Reviewing evidence."

        )


        transition(

            db,

            1,

            "escalate",

            "analyst01",

            "analyst",

            "Escalated for engineering review."

        )


        transition(

            db,

            1,

            "resolve",

            "manager01",

            "manager",

            "Simulated investigation completed."

        )


        print("\nIncident Lifecycle Test\n")

        history = get_history(db, 1)


        for entry in history:

            print(

                entry["actor"],

                "|",

                entry["state"],

                "|",

                entry["note"]

            )


        final = dashboard(db)

        assert len(final["tickets"]) == 5

        assert final["tickets"][0]["state"] == "Resolved"

        assert len(history) == 4


        print("\nMTTA:", final["mtta_seconds"], "seconds")

        print("MTTR:", final["mttr_seconds"], "seconds")

        print("\nIncident lifecycle test passed.")
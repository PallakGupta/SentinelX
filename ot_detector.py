# ==========================================
# SENTINELX OT DETECTION ENGINE
# ==========================================

from datetime import datetime, timezone
from collections import Counter

from ot_assets import get_asset
from ot_simulator import simulate_events


# ==========================================
# DETECTION RULES
# ==========================================

RULES = {

    "OT-001": {

        "name": "Unapproved controller configuration change",

        "severity": "Critical",

        "description": (
            "A controller configuration change "
            "was recorded without approval."
        ),

        "recommendation": (
            "Verify the change request and notify "
            "the automation engineering team."
        )

    },

    "OT-002": {

        "name": "Engineering access outside maintenance hours",

        "severity": "High",

        "description": (
            "Engineering access occurred outside "
            "the scheduled maintenance window."
        ),

        "recommendation": (
            "Confirm the maintenance schedule "
            "and verify the engineer's authorisation."
        )

    },

    "OT-003": {

        "name": "Unexpected production shutdown",

        "severity": "Critical",

        "description": (
            "Production equipment reported "
            "an unplanned shutdown."
        ),

        "recommendation": (
            "Notify plant operations and verify "
            "equipment safety and production status."
        )

    },

    "OT-004": {

        "name": "Unapproved remote access",

        "severity": "High",

        "description": (
            "Remote access was recorded without "
            "a corresponding approval."
        ),

        "recommendation": (
            "Review authentication evidence "
            "and validate remote access permissions."
        )

    },

    "OT-005": {

        "name": "Critical asset communication loss",

        "severity": "High",

        "description": (
            "A critical asset exceeded the "
            "configured heartbeat interval."
        ),

        "recommendation": (
            "Confirm communication status with "
            "the plant operations team."
        )

    },

    "OT-006": {

        "name": "Unexpected firmware modification",

        "severity": "Critical",

        "description": (
            "A firmware modification was recorded "
            "without an approved change request."
        ),

        "recommendation": (
            "Verify firmware records and escalate "
            "to the responsible engineering team."
        )

    }

}


# ==========================================
# EVENT EVALUATION
# ==========================================

def evaluate_event(event, asset):

    hour = datetime.fromisoformat(
        event["time"]
    ).astimezone(timezone.utc).hour

    kind = event["kind"]


    # OT-001

    if (
        kind == "config"
        and asset["type"] == "PLC"
        and event["approved"] is False
    ):

        return "OT-001"


    # OT-002
    # Simulated maintenance window:
    # 08:00 to 09:00 UTC

    if (
        kind == "engineering"
        and hour != 8
    ):

        return "OT-002"


    # OT-003

    if (
        kind == "shutdown"
        and event["planned"] is False
    ):

        return "OT-003"


    # OT-004

    if (
        kind == "remote"
        and event["approved"] is False
    ):

        return "OT-004"


    # OT-005

    if (
        kind == "heartbeat"
        and asset["criticality"] == "Critical"
        and event["gap"] >= 60
    ):

        return "OT-005"


    # OT-006

    if (
        kind == "firmware"
        and event["approved"] is False
    ):

        return "OT-006"

    return None


# ==========================================
# GENERATE SECURITY ALERTS
# ==========================================

def detect_ot_alerts(events):

    alerts = []

    for event in events:

        asset = get_asset(
            event["asset_id"]
        )

        if asset is None:

            raise ValueError(
                f"Unknown asset: {event['asset_id']}"
            )

        rule_id = evaluate_event(
            event,
            asset
        )

        if rule_id is None:
            continue

        rule = RULES[rule_id]

        alert = {

            "id": f"ALERT-{event['id']}",

            "rule_id": rule_id,

            "rule": rule["name"],

            "severity": rule["severity"],

            "description": rule["description"],

            "recommendation": rule["recommendation"],

            "time": event["time"],

            "asset_id": asset["id"],

            "asset_name": asset["name"],

            "asset_type": asset["type"],

            "criticality": asset["criticality"],

            "zone": asset["zone"],

            "owner": asset["owner"],

            "operational_impact": asset["impact"],

            "status": "New",

            "source": "Synthetic OT Simulation",

            "evidence": [event]

        }

        alerts.append(alert)

    return sorted(

        alerts,

        key=lambda alert: alert["time"],

        reverse=True

    )


# ==========================================
# OT SECURITY SUMMARY
# ==========================================

def get_ot_summary(events, alerts):

    severity = Counter(
        alert["severity"]
        for alert in alerts
    )

    affected_assets = {

        alert["asset_id"]

        for alert in alerts

    }

    return {

        "total_events": len(events),

        "total_alerts": len(alerts),

        "critical_alerts": severity["Critical"],

        "high_alerts": severity["High"],

        "medium_alerts": severity["Medium"],

        "affected_assets": len(affected_assets),

        "active_rules": len(RULES)

    }


# ==========================================
# LOCAL TEST
# ==========================================

if __name__ == "__main__":

    events = simulate_events()

    alerts = detect_ot_alerts(events)

    summary = get_ot_summary(events, alerts)

    print("\nSentinelX OT Detection Engine\n")

    for alert in alerts:

        print(
            alert["rule_id"],
            "|",
            alert["severity"],
            "|",
            alert["rule"]
        )

        print(
            "Asset:",
            alert["asset_name"]
        )

        print(
            "Potential impact:",
            alert["operational_impact"]
        )

        print("-" * 60)

    print("\nOT Security Summary\n")

    for key, value in summary.items():

        print(f"{key}: {value}")
        
        # ==========================================
# IT AND OT INCIDENT CORRELATION
# ==========================================

def correlate_demo(ot_alerts):

    import csv

    from pathlib import Path

    from detector import detect


    # Load synthetic IT authentication records

    with Path(__file__).with_name(
        "logins.csv"
    ).open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        logins = detect(
            list(csv.DictReader(file)),
            5
        )


    cases = []

    ordered = sorted(
        ot_alerts,
        key=lambda alert: alert["time"]
    )


    # Identify unapproved remote access events

    for alert in ordered:

        if alert["rule_id"] != "OT-004":

            continue

        remote = alert["evidence"][0]

        host = get_asset(
            remote["asset_id"]
        ).get("hostname")

        user = remote.get("user")

        if not host or not user or user == "-":

            continue

        start = datetime.fromisoformat(
            remote["time"]
        )


        # Match the most recent qualifying login

        for login in reversed(logins):

            success = login["evidence"][-1]

            if (
                success["host"],
                success["user"]
            ) != (host, user):

                continue


            gap = (

                start

                - datetime.fromisoformat(
                    success["time"]
                )

            ).total_seconds()


            # Five-minute correlation window

            if not 0 <= gap <= 300:

                continue


            # Collect subsequent OT alerts
            # as investigation context

            context = [

                item

                for item in ordered

                if 0 < (

                    datetime.fromisoformat(
                        item["time"]
                    )

                    - start

                ).total_seconds() <= 600

            ]


            cases.append({

                "login": login,

                "remote": remote,

                "gap": int(gap),

                "context": context

            })

            break

    return cases
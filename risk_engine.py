# ==========================================
# SENTINELX INDUSTRIAL RISK ENGINE
# ==========================================

from ot_assets import ASSETS

from ot_simulator import simulate_events

from ot_detector import (
    detect_ot_alerts,
    correlate_demo
)


# ==========================================
# SCORING CONFIGURATION
# ==========================================

SEVERITY = {

    "Critical": 50,

    "High": 35,

    "Medium": 20,

    "Low": 10

}


CRITICALITY = {

    "Critical": 25,

    "High": 15,

    "Medium": 10,

    "Low": 5

}


# ==========================================
# ASSET RISK CALCULATION
# ==========================================

def rank_assets(assets, alerts, correlations):

    linked = {

        case["remote"]["id"]

        for case in correlations

    }

    rows = []

    for asset in assets:

        matches = [

            alert

            for alert in alerts

            if alert["asset_id"] == asset["id"]

        ]


        # Count distinct detection rules

        rules = sorted({

            alert["rule_id"]

            for alert in matches

        })


        # Check direct IT/OT correlation

        direct = any(

            alert["rule_id"] == "OT-004"

            and event["id"] in linked

            for alert in matches

            for event in alert["evidence"]

        )


        # Calculate individual risk factors

        points = {

            "Severity": max(

                (
                    SEVERITY[alert["severity"]]

                    for alert in matches
                ),

                default=0

            ),

            "Criticality": (

                CRITICALITY[asset["criticality"]]

                if matches else 0

            ),

            "Multiple rules": (

                10 if len(rules) >= 2 else 0

            ),

            "Gateway match": (

                15 if direct else 0

            )

        }


        score = sum(points.values())


        # Assign investigation priority

        priority = (

            "P1" if score >= 80 else

            "P2" if score >= 60 else

            "P3" if score else

            "No alert"

        )


        rows.append({

            "id": asset["id"],

            "name": asset["name"],

            "score": score,

            "priority": priority,

            "points": points,

            "rules": rules

        })


    return sorted(

        rows,

        key=lambda row: (

            -row["score"],

            row["name"]

        )

    )


# ==========================================
# RISK SUMMARY
# ==========================================

def get_risk_summary(rankings):

    return {

        "total_assets": len(rankings),

        "p1_assets": sum(
            row["priority"] == "P1"
            for row in rankings
        ),

        "p2_assets": sum(
            row["priority"] == "P2"
            for row in rankings
        ),

        "p3_assets": sum(
            row["priority"] == "P3"
            for row in rankings
        ),

        "no_alert_assets": sum(
            row["priority"] == "No alert"
            for row in rankings
        ),

        "highest_score": max(
            (
                row["score"]
                for row in rankings
            ),
            default=0
        )

    }


# ==========================================
# LOCAL TEST
# ==========================================

if __name__ == "__main__":

    events = simulate_events()

    alerts = detect_ot_alerts(events)

    correlations = correlate_demo(alerts)

    rankings = rank_assets(
        ASSETS,
        alerts,
        correlations
    )

    summary = get_risk_summary(rankings)


    print("\nSentinelX Industrial Risk Engine\n")

    print("=" * 65)


    for asset in rankings:

        print(

            asset["name"],

            "|",

            asset["score"],

            "/ 100 |",

            asset["priority"]

        )

        print("Risk breakdown:")

        for factor, points in asset["points"].items():

            print(f"  {factor}: {points}")

        print(

            "Detection rules:",

            ", ".join(asset["rules"]) or "None"

        )

        print("-" * 65)


    print("\nRisk Summary\n")

    for key, value in summary.items():

        print(f"{key}: {value}")
# ==========================================
# SENTINELX INDUSTRIAL EVENT SIMULATOR
# ==========================================

from ot_assets import get_asset


def simulate_events():

    rows = [

        (
            "08:00",
            "EWS-01",
            "engineering",
            {}
        ),

        (
            "08:05",
            "PLC-01",
            "config",
            {"approved": True}
        ),

        (
            "08:10",
            "PLC-02",
            "firmware",
            {"approved": True}
        ),

        (
            "08:15",
            "PLC-01",
            "shutdown",
            {"planned": True}
        ),

        (
            "08:20",
            "GW-01",
            "remote",
            {"approved": True}
        ),

        (
            "08:25",
            "SCADA-01",
            "heartbeat",
            {"gap": 59}
        ),

        (
            "09:05",
            "GW-01",
            "remote",
            {
                "approved": False,
                "user": "arun"
            }
        ),

        (
            "09:06",
            "EWS-01",
            "engineering",
            {}
        ),

        (
            "09:07",
            "PLC-01",
            "config",
            {"approved": False}
        ),

        (
            "09:08",
            "PLC-02",
            "firmware",
            {"approved": False}
        ),

        (
            "09:09",
            "SCADA-01",
            "heartbeat",
            {"gap": 60}
        ),

        (
            "09:10",
            "PLC-01",
            "shutdown",
            {"planned": False}
        )

    ]

    events = []

    for i, row in enumerate(rows, 1):

        timestamp, asset_id, kind, details = row

        asset = get_asset("OT-" + asset_id)

        if asset is None:

            raise ValueError(
                f"Unknown asset: {asset_id}"
            )

        event = {

            "id": f"SIM-{i:02}",

            "time": (
                f"2026-12-01T{timestamp}:00Z"
            ),

            "asset_id": asset["id"],

            "asset_name": asset["name"],

            "asset_type": asset["type"],

            "zone": asset["zone"],

            "kind": kind,

            "source": "Synthetic OT Simulation",

            **details

        }

        events.append(event)

    return events


# ==========================================
# LOCAL TEST
# ==========================================

if __name__ == "__main__":

    events = simulate_events()

    print("\nSentinelX OT Event Simulator\n")

    for event in events:

        print(

            event["id"],

            "|",

            event["time"],

            "|",

            event["asset_name"],

            "|",

            event["kind"]

        )

    print("\nTotal events:", len(events))
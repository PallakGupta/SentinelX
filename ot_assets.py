# ==========================================
# SENTINELX INDUSTRIAL ASSET INVENTORY
# ==========================================

from collections import Counter


ASSETS = [

    {
        "id": "OT-PLC-01",
        "name": "Packaging Line 01",
        "type": "PLC",
        "zone": "Packaging",
        "criticality": "Critical",
        "status": "Online",
        "location": "Plant A",
        "owner": "Production Engineering",
        "impact": "Packaging operations may stop."
    },

    {
        "id": "OT-PLC-02",
        "name": "Filling Station 02",
        "type": "PLC",
        "zone": "Filling",
        "criticality": "Critical",
        "status": "Online",
        "location": "Plant A",
        "owner": "Process Engineering",
        "impact": "Filling operations may be interrupted."
    },

    {
        "id": "OT-HMI-01",
        "name": "Production Dashboard",
        "type": "HMI",
        "zone": "Operations",
        "criticality": "High",
        "status": "Online",
        "location": "Control Room",
        "owner": "Plant Operations",
        "impact": "Operators may lose process visibility."
    },

    {
        "id": "OT-SCADA-01",
        "name": "Plant Monitoring Server",
        "type": "SCADA",
        "zone": "Supervisory",
        "criticality": "Critical",
        "status": "Online",
        "location": "Control Room",
        "owner": "Automation Engineering",
        "impact": "Central monitoring may become unavailable."
    },

    {
        "id": "OT-EWS-01",
        "name": "Engineering Workstation",
        "type": "Engineering Workstation",
        "zone": "Engineering",
        "criticality": "High",
        "status": "Online",
        "location": "Engineering Office",
        "owner": "Automation Engineering",
        "impact": "Maintenance activities may be disrupted."
    },

    {
        "id": "OT-GW-01",
        "name": "Plant Gateway",
        "type": "Industrial Gateway",
        "hostname": "plant-gateway",
        "zone": "Industrial DMZ",
        "criticality": "Critical",
        "status": "Online",
        "location": "Server Room",
        "owner": "Network Security",
        "impact": "Plant connectivity may be affected."
    },

    {
        "id": "OT-HIST-01",
        "name": "Production Historian",
        "type": "Historian",
        "zone": "Data Collection",
        "criticality": "Medium",
        "status": "Online",
        "location": "Server Room",
        "owner": "Manufacturing IT",
        "impact": "Historical production data may be unavailable."
    }

]


# ==========================================
# ASSET LOOKUP
# ==========================================

def get_asset(asset_id):

    return next(
        (
            asset
            for asset in ASSETS
            if asset["id"] == asset_id
        ),
        None
    )


# ==========================================
# INVENTORY STATISTICS
# ==========================================

def get_asset_summary():

    criticality = Counter(
        asset["criticality"]
        for asset in ASSETS
    )

    status = Counter(
        asset["status"]
        for asset in ASSETS
    )

    return {

        "total_assets": len(ASSETS),

        "critical_assets": criticality["Critical"],

        "high_assets": criticality["High"],

        "medium_assets": criticality["Medium"],

        "online_assets": status["Online"],

        "offline_assets": status["Offline"],

        "data_source": "Simulated industrial environment"

    }


# ==========================================
# LOCAL TEST
# ==========================================

if __name__ == "__main__":

    print("\nSentinelX OT Asset Inventory\n")

    for asset in ASSETS:

        print(
            asset["id"],
            "|",
            asset["name"],
            "|",
            asset["criticality"],
            "|",
            asset["status"]
        )

    print("\nAsset Summary\n")

    for key, value in get_asset_summary().items():

        print(f"{key}: {value}")
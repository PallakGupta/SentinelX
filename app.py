import csv
import sqlite3

from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse

from pydantic import BaseModel, Field

from starlette.middleware.trustedhost import TrustedHostMiddleware

from detector import detect
from mitre_mapping import enrich_alerts
from threat_intelligence import check_ip_reputation
from ai_copilot import install_copilot

from report_generator import generate_report

from ai_copilot import analyse

from fastapi.responses import Response
from auth import install_auth
from fastapi import Request

from audit_logger import install_audit

from ot_assets import ASSETS, get_asset_summary

from ot_simulator import simulate_events

from ot_detector import (
    detect_ot_alerts,
    get_ot_summary,
    correlate_demo
)

from risk_engine import (
    rank_assets,
    get_risk_summary
)
from incident_api import router as incident_router
# Application configuration

ROOT = Path(__file__).resolve().parent

DB = ROOT / "reviews.sqlite3"

app = FastAPI(
    title="SentinelX Security Operations Center",
    version="1.2"
)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["localhost", "127.0.0.1"]
)


# Load synthetic security events

with (ROOT / "logins.csv").open(
    encoding="utf-8-sig",
    newline=""
) as file:

    events = list(csv.DictReader(file))


# Investigation review model

class Review(BaseModel):

    status: Literal[
        "Investigating",
        "Escalated",
        "Closed as benign"
    ]

    note: str = Field(
        min_length=1,
        max_length=1500
    )


# Database connection

def connect():

    db = sqlite3.connect(DB)

    db.execute("""
        CREATE TABLE IF NOT EXISTS reviews (
            id TEXT PRIMARY KEY,
            status TEXT,
            note TEXT
        )
    """)

    return db


# Dashboard endpoint

@app.get("/")
def home():

    return FileResponse(ROOT / "index.html")


# Security events and alert detection

@app.get("/api/lab")
def lab(threshold: int = Query(5, ge=1, le=10)):

    # Detect suspicious activity
    alerts = detect(events, threshold)

    # Enrich alerts with MITRE ATT&CK
    alerts = enrich_alerts(alerts)

    db = connect()

    try:

        for alert in alerts:

            row = db.execute(
                "SELECT status, note FROM reviews WHERE id=?",
                (alert["id"],)
            ).fetchone()

            alert["status"], alert["note"] = (
                row or ("New", "")
            )

    finally:

        db.close()

    return {
        "events": events,
        "alerts": alerts
    }


# Save investigation review

# ==========================================
# SAVE INVESTIGATION REVIEW
# ==========================================

@app.put("/api/reviews/{event_id}")
def save(
    event_id: str,
    review: Review,
    request: Request
):

    request.state.audit_details = review.status

    if (
        review.status == "Closed as benign"
        and request.state.role not in (
            "manager",
            "admin"
        )
    ):

        raise HTTPException(
            status_code=403,
            detail=(
                "Only managers and administrators "
                "can close incidents."
            )
        )

    valid_ids = {
        alert["id"]
        for alert in detect(events, 1)
    }

    if event_id not in valid_ids:

        raise HTTPException(
            status_code=404,
            detail="Unknown alert"
        )

    if not review.note.strip():

        raise HTTPException(
            status_code=422,
            detail="Add an investigation note"
        )

    db = connect()

    try:

        with db:

            db.execute(
                """
                INSERT OR REPLACE INTO reviews
                VALUES (?, ?, ?)
                """,
                (
                    event_id,
                    review.status,
                    review.note.strip()
                )
            )

    finally:

        db.close()

    return {
        "saved": True
    }


# ==========================================
# THREAT INTELLIGENCE
# ==========================================

@app.post("/api/threat-intelligence/{event_id}")
def threat_intelligence(event_id: str):

    event = next(
        (
            item for item in events
            if item["id"] == event_id
        ),
        None
    )

    if event is None:

        raise HTTPException(
            status_code=404,
            detail="Event not found"
        )

    ip = event.get("ip")

    if not ip or ip == "-":

        return {
            "status": "Skipped",
            "message": "No source IP available."
        }

    return check_ip_reputation(ip)

# ==========================================
# AI SOC COPILOT INTEGRATION
# ==========================================

def get_copilot_alerts(threshold):

    detected_alerts = detect(
        events,
        threshold
    )

    enriched_alerts = enrich_alerts(
        detected_alerts
    )

    return enriched_alerts


install_copilot(
    app,
    get_copilot_alerts
)

# ==========================================
# PDF INCIDENT REPORT
# ==========================================

@app.get("/api/report/{alert_id}")
def download_report(
    alert_id: str,
    request: Request,
    threshold: int = Query(
        5,
        ge=1,
        le=10
    )
):

    alerts = get_copilot_alerts(threshold)

    alert = next(
        (
            item for item in alerts
            if str(item["id"]) == alert_id
        ),
        None
    )

    if alert is None:

        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    db = connect()

    try:

        row = db.execute(
            """
            SELECT status, note
            FROM reviews
            WHERE id = ?
            """,
            (alert_id,)
        ).fetchone()

        alert["status"], alert["note"] = (
            row or ("New", "")
        )

    finally:

        db.close()

    analysis = analyse(alert)

    analyst = request.state.user

    pdf = generate_report(
        alert,
        analysis,
        analyst
    )

    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="'
                f'SentinelX_Incident_{alert_id}.pdf"'
            ),
            "Cache-Control": "no-store"
        }
    )
    
    # ==========================================
# AUTHENTICATION AND ACCESS CONTROL
# ==========================================

# ==========================================
# INDUSTRIAL SECURITY DASHBOARD
# ==========================================

@app.get("/ot")
def ot_dashboard():

    return FileResponse(
        ROOT / "ot.html"
    )


# ==========================================
# INDUSTRIAL SECURITY API
# ==========================================

@app.get("/api/ot")
def industrial_security(request: Request):

    if request.state.role not in (
        "admin",
        "manager",
        "analyst"
    ):

        raise HTTPException(
            status_code=403,
            detail="Access denied"
        )

    ot_events = simulate_events()

    ot_alerts = detect_ot_alerts(
        ot_events
    )

    summary = get_ot_summary(
        ot_events,
        ot_alerts
    )

    inventory = get_asset_summary()

    correlated_cases = correlate_demo(
        ot_alerts
    )

    rankings = rank_assets(
        ASSETS,
        ot_alerts,
        correlated_cases
    )

    risk_summary = get_risk_summary(
        rankings
    )

    return {

        "source": "Synthetic OT Simulation",

        "summary": summary,

        "inventory": inventory,

        "assets": ASSETS,

        "events": ot_events,

        "alerts": ot_alerts,

        "correlations": correlated_cases,

        "risk_rankings": rankings,

        "risk_summary": risk_summary

    }
    
app.include_router(incident_router)
install_auth(app)
install_audit(app)
    
# Start backend server

if __name__ == "__main__":

    import uvicorn

    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8000
    )
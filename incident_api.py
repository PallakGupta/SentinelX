import os
import sqlite3
import time

from contextlib import closing
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from pydantic import BaseModel, Field

from incident_engine import (
    setup,
    seed,
    dashboard,
    transition,
    get_history
)

from ot_assets import ASSETS

from ot_simulator import simulate_events

from ot_detector import (
    detect_ot_alerts,
    correlate_demo
)

from risk_engine import rank_assets
from fastapi.responses import Response

from ot_report import build_pdf

# ==========================================
# CONFIGURATION
# ==========================================

DB = (
    Path(os.environ["LOCALAPPDATA"])
    / "SentinelX-ot-incidents.sqlite3"
)

router = APIRouter()

names = {

    asset["id"]: asset["name"]

    for asset in ASSETS

}


# ==========================================
# DATABASE INITIALISATION
# ==========================================

with closing(sqlite3.connect(DB)) as db:

    setup(db)


def connect():

    db = sqlite3.connect(
        DB,
        timeout=5
    )

    db.row_factory = sqlite3.Row

    return db


# ==========================================
# INCIDENT UPDATE MODEL
# ==========================================

class Update(BaseModel):

    action: Literal[
        "ack",
        "escalate",
        "resolve"
    ]

    note: str = Field(
        min_length=1,
        max_length=1500
    )


# ==========================================
# INCIDENT DASHBOARD PAGE
# ==========================================

@router.get("/incidents")
def page():

    return FileResponse(
        Path(__file__).with_name(
            "incidents.html"
        )
    )


# ==========================================
# START INDUSTRIAL EXERCISE
# ==========================================

@router.post("/api/incidents/start")
def start(request: Request):

    if request.state.role not in (
        "manager",
        "admin"
    ):

        raise HTTPException(
            status_code=403,
            detail="Manager or admin required"
        )


    alerts = detect_ot_alerts(
        simulate_events()
    )

    rankings = rank_assets(
        ASSETS,
        alerts,
        correlate_demo(alerts)
    )


    with closing(connect()) as db:

        seed(db, rankings)


    return {
        "ok": True
    }


# ==========================================
# INCIDENT QUEUE
# ==========================================

@router.get("/api/incidents")
def queue(request: Request):

    with closing(connect()) as db, db:

        db.execute("BEGIN")

        data = dashboard(db)


        for ticket in data["tickets"]:

            ticket["name"] = names.get(
                ticket["asset"],
                ticket["asset"]
            )

            ticket["history"] = get_history(
                db,
                ticket["id"]
            )


    data.update(

        user=request.state.user,

        role=request.state.role,

        now=time.time()

    )

    return data


# ==========================================
# UPDATE INCIDENT STATUS
# ==========================================

@router.post("/api/incidents/{ticket}")
def update(

    ticket: int,

    change: Update,

    request: Request

):

    request.state.audit_target = (
        f"INC-{ticket:04d}"
    )

    request.state.audit_details = (
        change.action
    )


    with closing(connect()) as db:

        try:

            transition(

                db,

                ticket,

                change.action,

                request.state.user,

                request.state.role,

                change.note

            )


        except LookupError as error:

            raise HTTPException(
                status_code=404,
                detail=str(error)
            )


        except PermissionError as error:

            raise HTTPException(
                status_code=403,
                detail=str(error)
            )


        except ValueError as error:

            raise HTTPException(
                status_code=(
                    409
                    if change.note.strip()
                    else 422
                ),
                detail=str(error)
            )


    return {
        "ok": True
    }
    
    # ==========================================
# INDUSTRIAL INCIDENT REPORT DOWNLOAD
# ==========================================

@router.get("/api/incidents/{ticket}/report")
def incident_report(
    ticket: int,
    request: Request
):

    request.state.audit_target = (
        f"INC-{ticket:04d}"
    )


    # Restrict exports to managers and admins

    if request.state.role not in (
        "manager",
        "admin"
    ):

        raise HTTPException(
            status_code=403,
            detail="Manager or admin required"
        )


    # Retrieve incident and investigation history

    with closing(connect()) as db, db:

        db.execute("BEGIN")

        item = next(

            (

                incident

                for incident in dashboard(db)["tickets"]

                if incident["id"] == ticket

            ),

            None

        )


        if item is None:

            raise HTTPException(
                status_code=404,
                detail="Incident not found"
            )


        history = get_history(
            db,
            ticket
        )


    # Retrieve simulated industrial evidence

    alerts = detect_ot_alerts(
        simulate_events()
    )


    # Generate incident PDF

    pdf = build_pdf(

        item,

        history,

        alerts,

        names.get(
            item["asset"],
            item["asset"]
        ),

        request.state.user

    )


    return Response(

        content=pdf,

        media_type="application/pdf",

        headers={

            "Content-Disposition": (

                f'attachment; filename="'

                f'SentinelX_INC-{ticket:04d}.pdf"'

            ),

            "Cache-Control": "no-store"

        }

    )
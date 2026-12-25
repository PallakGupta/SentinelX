from datetime import datetime, timezone
from html import escape
from io import BytesIO
from time import time

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    PageBreak
)


# ==========================================
# TIMESTAMP CONVERSION
# ==========================================

def utc(ts):

    return datetime.fromtimestamp(
        ts,
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S")


# ==========================================
# RESPONSE TIME FORMATTING
# ==========================================

def elapsed(seconds):

    minutes, seconds = divmod(
        seconds,
        60
    )

    hours, minutes = divmod(
        minutes,
        60
    )

    return f"{hours}h {minutes}m {seconds}s"


# ==========================================
# INDUSTRIAL INCIDENT PDF GENERATOR
# ==========================================

def build_pdf(
    t,
    history,
    alerts,
    name,
    exporter
):

    now = int(time())

    code = f"INC-{t['id']:04d}"

    output = BytesIO()


    doc = SimpleDocTemplate(

        output,

        pagesize=A4,

        title=code,

        leftMargin=44,

        rightMargin=44,

        topMargin=70,

        bottomMargin=55

    )


    styles = getSampleStyleSheet()

    styles["Heading2"].textColor = (
        colors.HexColor("#08776d")
    )

    styles["BodyText"].leading = 15

    story = []


    # ======================================
    # SAFE TEXT RENDERING
    # ======================================

    def line(value, style="BodyText"):

        text = escape(
            str(value)
        ).replace("\n", "<br/>")

        story.append(

            Paragraph(
                text,
                styles[style]
            )

        )


    # ======================================
    # HEADER AND FOOTER
    # ======================================

    def frame(canvas, doc):

        canvas.saveState()

        canvas.setFillColor(
            colors.HexColor("#102936")
        )

        canvas.rect(
            0,
            A4[1] - 45,
            A4[0],
            45,
            fill=1,
            stroke=0
        )

        canvas.setFillColor(colors.white)

        canvas.setFont(
            "Helvetica-Bold",
            11
        )

        canvas.drawString(
            44,
            A4[1] - 28,
            "SentinelX   /   INDUSTRIAL SECURITY"
        )

        canvas.drawRightString(
            A4[0] - 44,
            A4[1] - 28,
            "SIMULATION"
        )

        canvas.setFillColor(
            colors.HexColor("#46586b")
        )

        canvas.setFont(
            "Helvetica",
            9
        )

        canvas.drawString(
            44,
            28,
            f"{code}   |   All times UTC   |   Training exercise"
        )

        canvas.drawRightString(
            A4[0] - 44,
            28,
            f"Page {doc.page}"
        )

        canvas.restoreState()


    # ======================================
    # INCIDENT OVERVIEW
    # ======================================

    line(
        f"{code}   |   {name}",
        "Heading1"
    )

    line(

        f"{t['asset']}   |   "

        f"{t['priority']}   |   "

        f"Risk {t['score']}/100   |   "

        f"{t['state']}"

    )

    line(
        f"Owner: {t['owner'] or 'Unassigned'}"
    )

    line(
        f"Exported by {exporter} at {utc(now)}"
    )


    # ======================================
    # SLA PERFORMANCE
    # ======================================

    line(
        "Response performance",
        "Heading2"
    )

    line(
        f"Ticket opened: {utc(t['opened'])}"
    )


    for label, field, due in [

        (
            "Acknowledgement",
            "ack",
            "ack_due"
        ),

        (
            "Resolution",
            "resolved",
            "due"
        )

    ]:

        end = t[field]

        target = elapsed(
            t[due] - t["opened"]
        )


        if end is None:

            result = (

                "Overdue"

                if now > t[due]

                else "Pending"

            )

        else:

            outcome = (

                "Met"

                if end <= t[due]

                else "Late"

            )

            result = (

                f"{outcome} in "

                f"{elapsed(end - t['opened'])}"

            )


        line(

            f"{label}: {result}   |   "

            f"Target {target}   |   "

            f"Due {utc(t[due])}"

        )


    # ======================================
    # INDUSTRIAL EVIDENCE
    # ======================================

    line(
        "Simulated plant timeline",
        "Heading2"
    )

    line(

        "Reconstructed from the current simulator "

        "for this asset. Timing alone cannot "

        "establish a cause."

    )


    rules = (

        {

            rule.strip()

            for rule in history[0]["note"].split(",")

        }

        if history

        else set()

    )


    matches = [

        alert

        for alert in alerts

        if (

            alert["asset_id"] == t["asset"]

            and alert["rule_id"] in rules

        )

    ]


    if not matches:

        line(
            "No matching simulated evidence available."
        )


    for alert in sorted(

        matches,

        key=lambda item: item["time"]

    ):

        ids = ", ".join(

            event["id"]

            for event in alert["evidence"]

        )


        line(

            f"{alert['time']}   |   "

            f"{alert['rule_id']}   |   "

            f"{ids}",

            "Heading3"

        )


        line(alert["rule"])


        line(

            "Potential impact: "

            + alert["operational_impact"]

        )


        line(

            "Suggested check: "

            + alert["recommendation"]

        )


    # ======================================
    # INVESTIGATION HISTORY
    # ======================================

    story.append(PageBreak())


    line(
        "Investigation history",
        "Heading1"
    )


    for entry in history:

        line(

            f"{utc(entry['at'])}   |   "

            f"{entry['actor']}   |   "

            f"{entry['state']}",

            "Heading3"

        )

        line(entry["note"])


    # ======================================
    # MANAGEMENT REVIEW
    # ======================================

    line(
        "Management review",
        "Heading2"
    )


    closed = next(

        (

            entry

            for entry in reversed(history)

            if entry["state"] == "Resolved"

        ),

        None

    )


    if closed:

        line(

            f"Resolution recorded by "

            f"{closed['actor']} at "

            f"{utc(closed['at'])}."

        )

    else:

        line("Resolution pending.")


    line("Separate sign-off pending")


    line(

        "Reviewer ____________________    "

        "Signature ____________________"

    )


    line(
        "Date ________________________"
    )


    # ======================================
    # BUILD PDF
    # ======================================

    doc.build(

        story,

        onFirstPage=frame,

        onLaterPages=frame

    )

    return output.getvalue()
from io import BytesIO

from datetime import datetime, timezone

from html import escape

from reportlab.lib import colors

from reportlab.lib.pagesizes import A4

from reportlab.platypus import KeepTogether

from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle
)

from reportlab.lib.units import mm

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


# ==========================================
# REPORT THEME
# ==========================================

NAVY = colors.HexColor("#102039")

TEAL = colors.HexColor("#087F73")

GREY = colors.HexColor("#64748B")

LIGHT = colors.HexColor("#F1F5F9")

BORDER = colors.HexColor("#CBD5E1")


# ==========================================
# REPORT GENERATION
# ==========================================

def generate_report(alert, analysis, analyst):

    buffer = BytesIO()

    document = SimpleDocTemplate(

        buffer,

        pagesize=A4,

        rightMargin=18 * mm,

        leftMargin=18 * mm,

        topMargin=22 * mm,

        bottomMargin=22 * mm,

        title="SentinelX Incident Report"

    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(

        "ReportTitle",

        parent=styles["Title"],

        fontName="Helvetica-Bold",

        fontSize=24,

        leading=30,

        textColor=NAVY,

        alignment=0

    )

    heading_style = ParagraphStyle(

        "ReportHeading",

        parent=styles["Heading2"],

        fontName="Helvetica-Bold",

        fontSize=14,

        leading=18,

        textColor=TEAL,

        spaceBefore=15,

        spaceAfter=10,

        keepWithNext=True

    )

    body_style = ParagraphStyle(

        "ReportBody",

        parent=styles["BodyText"],

        fontSize=10,

        leading=15,

        textColor=NAVY,

        spaceAfter=7

    )

    small_style = ParagraphStyle(

        "ReportSmall",

        parent=body_style,

        fontSize=8,

        leading=11,

        textColor=GREY

    )

    story = []

    evidence = alert["evidence"]

    final_event = evidence[-1]

    mitre = alert.get("mitre") or {}

    generated = datetime.now(

        timezone.utc

    ).strftime("%d %B %Y, %H:%M UTC")

    report_id = (

        f"SX-{alert['id']}-"

        f"{datetime.now(timezone.utc):%Y%m%d%H%M%S}"

    )


    # Safe text formatting

    def text(value):

        return escape(
            str(value if value is not None else "-")
        ).replace("\n", "<br/>")


    def paragraph(value):

        return Paragraph(
            text(value),
            body_style
        )


    def heading(value):

        story.append(

            Paragraph(
                text(value),
                heading_style
            )

        )


    def information_table(rows):

        formatted = [

            [

                Paragraph(
                    "<b>" + text(key) + "</b>",
                    body_style
                ),

                paragraph(value)

            ]

            for key, value in rows

        ]

        table = Table(

            formatted,

            colWidths=[
                48 * mm,
                126 * mm
            ]

        )

        table.setStyle(TableStyle([

            ("BACKGROUND", (0, 0), (0, -1), LIGHT),

            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),

            ("VALIGN", (0, 0), (-1, -1), "TOP"),

            ("LEFTPADDING", (0, 0), (-1, -1), 9),

            ("RIGHTPADDING", (0, 0), (-1, -1), 9),

            ("TOPPADDING", (0, 0), (-1, -1), 6),

            ("BOTTOMPADDING", (0, 0), (-1, -1), 4)

        ]))

        story.append(table)


    # ==========================================
    # REPORT HEADER
    # ==========================================

    story.append(

        Paragraph(
            "SentinelX",
            title_style
        )

    )

    story.append(

        Paragraph(
            "SECURITY OPERATIONS CENTER",
            small_style
        )

    )

    story.append(Spacer(1, 10))

    story.append(

        Paragraph(
            "Security Incident Investigation Report",
            styles["Heading1"]
        )

    )

    story.append(

        paragraph(
            "Classification: Confidential | "
            "Analyst review required"
        )

    )


    # ==========================================
    # INCIDENT DETAILS
    # ==========================================

    heading("01. Incident overview")

    information_table([

        ("Report ID", report_id),

        ("Generated", generated),

        ("Alert ID", alert["id"]),

        ("Analyst", analyst),

        ("Detection rule", alert.get("rule")),

        ("Severity", alert.get("severity")),

        ("Status", alert.get("status", "New")),

        ("Account", final_event.get("user")),

        ("Destination host", final_event.get("host")),

        ("Source IP", final_event.get("ip")),

        ("First event", evidence[0]["time"]),

        ("Last event", final_event["time"])

    ])


    # ==========================================
    # EVIDENCE TIMELINE
    # ==========================================

    heading("02. Authentication evidence")

    rows = [

        [

            "Record ID",

            "Timestamp (UTC)",

            "Event ID",

            "Result"

        ]

    ]

    for event in evidence:

        rows.append([

            paragraph(event["id"]),

            paragraph(event["time"]),

            paragraph(event.get("event", "-")),

            paragraph(event["result"].upper())

        ])

    event_table = Table(

        rows,

        colWidths=[

            30 * mm,

            72 * mm,

            30 * mm,

            42 * mm

        ],

        repeatRows=1

    )

    event_table.setStyle(TableStyle([

        ("BACKGROUND", (0, 0), (-1, 0), NAVY),

        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),

        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),

        ("FONTSIZE", (0, 0), (-1, 0), 9),

        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),

        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
            [colors.white, LIGHT]),

        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),

        ("TOPPADDING", (0, 0), (-1, -1), 7),

        ("BOTTOMPADDING", (0, 0), (-1, -1), 5)

    ]))

    story.append(event_table)


    # ==========================================
    # MITRE ATT&CK
    # ==========================================

    heading("03. MITRE ATT&CK mapping")

    information_table([

        ("Rule ID", mitre.get("rule_id")),

        ("Technique ID", mitre.get("technique_id")),

        ("Technique", mitre.get("technique_name")),

        ("Tactic", mitre.get("tactic")),

        ("Reference", mitre.get("reference"))

    ])

    story.append(Spacer(1, 10))

    story.append(

        paragraph(

            mitre.get(
                "description",
                "No mapping available."
            )

        )

    )

    story.append(

        paragraph(
            "Technique mappings are investigation "
            "hypotheses and do not independently "
            "confirm malicious activity."
        )

    )


    # ==========================================
    # AI ASSESSMENT
    # ==========================================

    heading("04. AI-assisted assessment")

    story.append(

        paragraph(

            analysis.get(
                "analysis",
                "Assessment unavailable."
            )

        )

    )

    story.append(

        Paragraph(

            text(
                analysis.get("source", "")
            ),

            small_style

        )

    )


      # POTENTIAL FALSE POSITIVES

    false_positive_section = [

        Paragraph(
            "05. Potential false positives",
            heading_style
        )

    ]

    for index, item in enumerate(

        mitre.get("false_positives", []),

        1

    ):

        false_positive_section.append(

            paragraph(f"{index}. {item}")

        )

    story.append(

        KeepTogether(false_positive_section)

    )

    # ==========================================
    # ANALYST FINDINGS
    # ==========================================

    heading("06. Analyst findings")

    story.append(

        paragraph(

            alert.get("note")

            or "No analyst observations recorded."

        )

    )


    # ==========================================
    # SIGN-OFF
    # ==========================================

    heading("07. Analyst sign-off")

    information_table([

        ("Prepared by", analyst),

        ("Review status", "Pending verification"),

        ("Reviewed by", ""),

        ("Signature", ""),

        ("Date", "")

    ])


    # Page footer

    def footer(canvas, doc):

        canvas.saveState()

        canvas.setStrokeColor(BORDER)

        canvas.line(

            18 * mm,

            16 * mm,

            192 * mm,

            16 * mm

        )

        canvas.setFont("Helvetica", 8)

        canvas.setFillColor(GREY)

        canvas.drawString(

            18 * mm,

            10 * mm,

            "SentinelX | Confidential | "
            "Security Incident Report"

        )

        canvas.drawRightString(

            192 * mm,

            10 * mm,

            f"Page {doc.page}"

        )

        canvas.restoreState()


    document.build(

        story,

        onFirstPage=footer,

        onLaterPages=footer

    )

    pdf = buffer.getvalue()

    buffer.close()

    return pdf
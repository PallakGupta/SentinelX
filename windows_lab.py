import os
import sys
import ipaddress
import uvicorn
import xml.etree.ElementTree as ET
from advanced_detector import detect_repeated_failures

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from fastapi.responses import HTMLResponse

import app as lab
from detector import detect
import asyncio
import time
from event_history import install_history
from soc_chat import install_chat


# Windows event IDs
RESULT = {
    "4624": "success",
    "4625": "failure"
}


# Read and process Windows security logs
def read_snapshot(xml):

    root = ET.fromstring("<Events>" + xml + "</Events>")

    rows = {}

    for event in root.findall("{*}Event"):

        system = event.find("{*}System")

        if system is None:
            continue

        code = system.findtext("{*}EventID")

        if code not in RESULT:
            continue

        provider = system.find("{*}Provider")

        if (
            provider is None
            or provider.get("Name")
            != "Microsoft-Windows-Security-Auditing"
        ):
            continue

        # Extract event data
        fields = {
            node.get("Name"): (node.text or "").strip()
            for node in event.findall(
                "{*}EventData/{*}Data"
            )
        }

        # Extract timestamp
        stamp = system.find(
            "{*}TimeCreated"
        ).attrib["SystemTime"]

        utc = datetime.fromisoformat(
            stamp.replace("Z", "+00:00")
        ).astimezone(timezone.utc)

        # Extract unique event record ID
        record = system.findtext(
            "{*}EventRecordID"
        )

        if not record or not record.isdecimal():
            raise ValueError("Missing Windows record ID")

        # Extract hostname and username
        host = system.findtext("{*}Computer") or "-"

        name = fields.get("TargetUserName", "")
        domain = fields.get("TargetDomainName", "")

        if domain in ("", "-"):
            user = name
        else:
            user = domain + "\\" + name

        # Validate IP address
        try:
            addr = ipaddress.ip_address(
                fields.get("IpAddress", "")
            )

            addr = getattr(
                addr, "ipv4_mapped", None
            ) or addr

            ip = "-" if addr.is_unspecified else str(addr)

        except ValueError:
            ip = "-"

        # Convert Windows logs into SentinelX format
        rows[record] = {
            "id": record,
            "time": utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "user": user or "-",
            "ip": ip,
            "host": host,
            "result": RESULT[code],
            "event": code,
            "logon": fields.get("LogonType", "-"),
            "eligible": (
                ip != "-"
                and name not in ("", "-")
                and host != "-"
            )
        }

    # Sort events chronologically
    return sorted(
        rows.values(),
        key=lambda event: (
            event["time"],
            int(event["id"])
        )
    )


# Apply existing detection rules
def correlate(events, threshold=5):

    all_alerts = []

    # Rule 1: Failures followed by success
    valid_events = [
        event for event in events
        if event["eligible"]
    ]

    login_alerts = detect(valid_events, threshold)

    for alert in login_alerts:

        alert["rule"] = "Failures followed by success"
        alert["severity"] = "High"

        all_alerts.append(alert)

    # Rule 2: Repeated authentication failures
    failure_alerts = detect_repeated_failures(
        events,
        threshold
    )

    all_alerts.extend(failure_alerts)

    # Display newest alerts first
    all_alerts.sort(
        key=lambda alert: alert["evidence"][-1]["time"],
        reverse=True
    )

    return all_alerts


# Configure the existing application
def configure(rows, folder):

    counts = Counter(
        event["event"] for event in rows
    )

    summary = (
        f'{len(rows)} events | '
        f'{counts["4624"]} successful | '
        f'{counts["4625"]} failed | '
        f'{sum(e["eligible"] for e in rows)} '
        f'eligible for IP matching'
    )

    print(summary)

    # Replace simulated events in memory
    lab.events = rows

    # Use Windows event correlation
    lab.detect = correlate

    # Separate database for Windows investigations
    lab.DB = folder / "SentinelX-windows-reviews.sqlite3"

    # Load existing dashboard
    page = (
        lab.ROOT / "index.html"
    ).read_text(encoding="utf-8")

    # Update dashboard heading
    page = page.replace(
        "Synthetic data · Local lab",
        "Windows Security · Snapshot"
    )

    # Display event statistics
    page = page.replace(
        "Login investigation</h1>",
        "Login investigation</h1>"
        + "<p>" + summary + "</p>"
        + "<p>4624 = Success | 4625 = Failure</p>"
    )

    # Display complete date and time
    page = page.replace(
        "e.time.slice(11,19)",
        "e.time.slice(0,19).replace('T',' ')"
    )

    # Add Windows event ID and logon type columns
    page = page.replace(
        "['id','time','user','ip','host','result']",
        "['id','time','event','logon',"
        "'user','ip','host','result']"
    )

    page = page.replace(
        "['id','time','result']",
        "['id','time','event','logon','result']"
    )

       # Automatic log refresh
        # Automatic log refresh
    last_modified = None
    refresh_lock = asyncio.Lock()

    @lab.app.middleware("http")
    async def snapshot_page(request, call_next):

        nonlocal last_modified

        source = folder / "SentinelX-logins.xml"

        # Check for updated Windows security logs
        if request.url.path in ("/", "/api/lab"):

            async with refresh_lock:

                try:

                    modified = source.stat().st_mtime_ns

                    if modified != last_modified:

                        xml = await asyncio.to_thread(
                            source.read_text,
                            encoding="utf-8-sig"
                        )

                        updated_rows = await asyncio.to_thread(
                            read_snapshot,
                            xml
                        )

                        if updated_rows:

                            lab.events = updated_rows
                            last_modified = modified

                            current_time = datetime.now().strftime(
                                "%H:%M:%S"
                            )

                            print(
                                f"[{current_time}] "
                                f"[AUTO REFRESH] "
                                f"{len(updated_rows)} events loaded"
                            )

                except Exception as error:

                    print(
                        f"[REFRESH ERROR] {error}"
                    )

        # Serve dashboard
                # Pass requests through authentication

        response = await call_next(request)
        
        # Disable browser caching
        response.headers["Cache-Control"] = "no-store"

        # Collector health monitoring
        if last_modified is not None:

            age = max(
                0,
                int(
                    time.time()
                    - last_modified / 1_000_000_000
                )
            )

            response.headers["X-Collector-Age"] = str(age)

            if age <= 60:

                collector_status = "Healthy"

            elif age <= 120:

                collector_status = "Delayed"

            else:

                collector_status = "Stale"

            response.headers["X-Collector-Status"] = (
                collector_status
            )

        else:

            response.headers["X-Collector-Status"] = (
                "Unknown"
            )

        return response
    
    install_history(lab.app, folder, read_snapshot)

    install_chat(lab.app, folder)

    return lab.app

# Start the application
if __name__ == "__main__":

    folder = Path(os.environ["LOCALAPPDATA"])

    source = folder / "SentinelX-logins.xml"

    try:

        rows = read_snapshot(
            source.read_text(
                encoding="utf-8-sig"
            )
        )

    except (
        OSError,
        ET.ParseError,
        ValueError,
        KeyError,
        AttributeError
    ) as error:

        sys.exit(
            f"Cannot read {source.name}: "
            f"{type(error).__name__}. "
            "Repeat the PowerShell export."
        )

    if not rows:

        sys.exit(
            "No Windows login events found."
        )

    uvicorn.run(
        configure(rows, folder),
        host="127.0.0.1",
        port=8001
    )
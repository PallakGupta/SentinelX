"""Correlate synthetic login events in event-time order."""
from collections import defaultdict, deque
from datetime import datetime, timedelta

WINDOW = timedelta(minutes=5)


def timestamp(event):
    return datetime.strptime(event["time"], "%Y-%m-%dT%H:%M:%SZ")


def detect(events, threshold=5):
    pending = defaultdict(deque)
    seen = set()
    alerts = []
    for event in sorted(events, key=timestamp):
        if event["id"] in seen:
            continue
        seen.add(event["id"])
        key = (event["user"], event["ip"], event["host"])
        failures = pending[key]
        cutoff = timestamp(event) - WINDOW
        while failures and timestamp(failures[0]) < cutoff:
            failures.popleft()
        if event["result"] == "failure":
            failures.append(event)
        elif event["result"] == "success":
            if len(failures) >= threshold:
                alerts.append({"id": event["id"], "evidence": [*failures, event]})
            failures.clear()
    return alerts

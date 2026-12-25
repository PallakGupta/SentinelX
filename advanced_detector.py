from collections import defaultdict, deque
from datetime import timedelta

from detector import timestamp


WINDOW = timedelta(minutes=5)

INTERACTIVE_TYPES = {"2", "7", "10", "11"}


def detect_repeated_failures(events, threshold=5):

    failures = defaultdict(deque)
    alerts = []
    seen = set()

    for event in sorted(events, key=timestamp):

        # Ignore duplicate events
        if event["id"] in seen:
            continue

        seen.add(event["id"])

        # Focus on interactive authentication
        if event.get("logon") not in INTERACTIVE_TYPES:
            continue

        if event["user"] in ("", "-"):
            continue

        if event["host"] in ("", "-"):
            continue

        # Group events by account and computer
        key = (
            event["user"].casefold(),
            event["host"].casefold(),
            event["logon"]
        )

        current_time = timestamp(event)

        queue = failures[key]

        # Remove events older than five minutes
        while queue and (
            current_time - timestamp(queue[0]) > WINDOW
        ):
            queue.popleft()

        # Reset after successful authentication
        if event["result"] == "success":
            queue.clear()
            continue

        if event["result"] != "failure":
            continue

        queue.append(event)

        # Generate an alert
        if len(queue) >= threshold:

            alerts.append({
                "id": "FAIL-" + str(event["id"]),
                "rule": "Repeated authentication failures",
                "severity": "Medium",
                "user": event["user"],
                "host": event["host"],
                "evidence": list(queue)
            })

            # Start a new group after alerting
            queue.clear()

    return alerts
    
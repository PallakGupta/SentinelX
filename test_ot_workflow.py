import sqlite3
import unittest

from copy import deepcopy
from io import BytesIO
from unittest.mock import patch

from pypdf import PdfReader

from ot_assets import ASSETS
from ot_simulator import simulate_events
from ot_detector import detect_ot_alerts, correlate_demo
from risk_engine import rank_assets
from incident_engine import (
    setup,
    seed,
    dashboard,
    transition,
    get_history,
)
from ot_report import build_pdf


class OTWorkflowTests(unittest.TestCase):

    def setUp(self):
        self.events = simulate_events()
        self.alerts = detect_ot_alerts(self.events)
        self.correlations = correlate_demo(self.alerts)

        self.rankings = rank_assets(
            ASSETS,
            self.alerts,
            self.correlations
        )

        # Isolated database for every test
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

        setup(self.db)

        self.start = 1798197797

        with patch(
            "incident_engine.time.time",
            return_value=self.start
        ):
            seed(self.db, self.rankings)

        self.ticket = next(
            t for t in dashboard(self.db)["tickets"]
            if t["asset"] == "OT-PLC-01"
        )

        self.ticket_id = self.ticket["id"]

    def change(self, action, actor, role, seconds, note):
        with patch(
            "incident_engine.time.time",
            return_value=self.start + seconds
        ):
            transition(
                self.db,
                self.ticket_id,
                action,
                actor,
                role,
                note
            )

    def acknowledge(self):
        self.change(
            "ack", "analyst01", "analyst",
            23, "Reviewing industrial evidence."
        )

    def resolve(self):
        self.acknowledge()

        self.change(
            "escalate", "analyst01", "analyst",
            116, "Engineering review requested."
        )

        self.change(
            "resolve", "manager01", "manager",
            164, "Simulation investigation completed."
        )

    def test_asset_inventory(self):
        self.assertEqual(len(ASSETS), 7)

    def test_simulated_events(self):
        self.assertEqual(len(self.events), 12)

    def test_ot_alert_count(self):
        self.assertEqual(len(self.alerts), 6)

    def test_detection_rule_coverage(self):
        rules = {a["rule_id"] for a in self.alerts}

        self.assertEqual(
            rules,
            {f"OT-{i:03d}" for i in range(1, 7)}
        )

    def test_it_ot_correlation(self):
        self.assertEqual(len(self.correlations), 1)

        incident = self.correlations[0]

        self.assertEqual(incident["remote"]["user"], "arun")
        self.assertEqual(incident["gap"], 40)
        self.assertEqual(len(incident["context"]), 5)

    def test_unrelated_account(self):
        alerts = deepcopy(self.alerts)

        for alert in alerts:
            if alert["rule_id"] == "OT-004":
                alert["evidence"][0]["user"] = "different_user"

        self.assertEqual(correlate_demo(alerts), [])

    def test_risk_score(self):
        self.assertEqual(self.ticket["score"], 85)
        self.assertEqual(self.ticket["priority"], "P1")

    def test_incident_count(self):
        self.assertEqual(
            len(dashboard(self.db)["tickets"]),
            5
        )

    def test_duplicate_prevention(self):
        seed(self.db, self.rankings)

        self.assertEqual(
            len(dashboard(self.db)["tickets"]),
            5
        )

    def test_p1_sla(self):
        ticket = self.ticket

        self.assertEqual(
            ticket["ack_due"] - ticket["opened"], 900
        )

        self.assertEqual(
            ticket["due"] - ticket["opened"], 3600
        )

    def test_analyst_cannot_resolve(self):
        self.acknowledge()

        with self.assertRaises(PermissionError):
            self.change(
                "resolve", "analyst01", "analyst",
                60, "Attempting resolution."
            )

    def test_other_analyst_cannot_escalate(self):
        self.acknowledge()

        with self.assertRaises(PermissionError):
            self.change(
                "escalate", "analyst02", "analyst",
                60, "Attempting escalation."
            )

    def test_blank_note_rejected(self):
        with self.assertRaises(ValueError):
            self.change(
                "ack", "analyst01", "analyst",
                10, "   "
            )

    def test_incident_lifecycle(self):
        self.resolve()

        history = get_history(self.db, self.ticket_id)

        self.assertEqual(
            [h["state"] for h in history],
            ["New", "Acknowledged", "Escalated", "Resolved"]
        )

        self.assertEqual(history[-1]["actor"], "manager01")

    def test_response_metrics(self):
        self.resolve()

        data = dashboard(self.db)

        self.assertEqual(data["mtta_seconds"], 23)
        self.assertEqual(data["mttr_seconds"], 164)

    def test_pdf_report(self):
        self.resolve()

        ticket = next(
            t for t in dashboard(self.db)["tickets"]
            if t["id"] == self.ticket_id
        )

        pdf = build_pdf(
            ticket,
            get_history(self.db, self.ticket_id),
            self.alerts,
            "Packaging Line 01",
            "manager01"
        )

        reader = PdfReader(BytesIO(pdf))

        self.assertEqual(len(reader.pages), 2)

        text = " ".join(
            " ".join(
                page.extract_text()
                for page in reader.pages
            ).split()
        )

        for expected in [
            "Packaging Line 01",
            "Risk 85/100",
            "OT-001",
            "OT-003",
            "SIM-09",
            "SIM-12",
            "Acknowledgement: Met in 0h 0m 23s",
            "Resolution: Met in 0h 2m 44s",
            "Investigation history",
            "Resolution recorded by manager01"
        ]:
            self.assertIn(expected, text)

        self.assertNotIn("SIM-10", text)


if __name__ == "__main__":
    unittest.main()
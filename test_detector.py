import csv
import unittest
from pathlib import Path
from detector import detect


class LoginTests(unittest.TestCase):
    def setUp(self):
        with Path(__file__).with_name("logins.csv").open() as file:
            self.events = list(csv.DictReader(file))
        self.chain = [e for e in self.events if e["user"] == "arun"]

    def test_default(self):
        self.assertEqual([a["id"] for a in detect(self.events)], ["8"])

    def test_lower_threshold(self):
        self.assertEqual([a["id"] for a in detect(self.events, 3)], ["8","12"])

    def test_separate_groups(self):
        for key in ("ip", "host", "user"):
            first = dict(self.chain[0], **{key:"different"})
            self.assertFalse(detect([first] + self.chain[1:]))

    def test_boundary(self):
        self.chain[-1]["time"] = "2026-12-01T09:06:00Z"
        self.assertEqual(len(detect(self.chain)), 1)
        self.chain[-1]["time"] = "2026-12-01T09:06:01Z"
        self.assertFalse(detect(self.chain))

    def test_success_resets(self):
        self.assertEqual(len(detect(self.chain + [dict(self.chain[-1], id="99")])), 1)

    def test_no_success(self):
        self.assertFalse(detect(self.chain[:-1]))

    def test_duplicate(self):
        self.assertFalse(detect(self.chain[1:] + [self.chain[1]]))

    def test_unordered(self):
        self.assertEqual(detect(self.events), detect(reversed(self.events)))

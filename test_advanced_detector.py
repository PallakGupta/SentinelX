import unittest

from advanced_detector import detect_repeated_failures


class AdvancedDetectionTests(unittest.TestCase):

    def setUp(self):

        self.events = []

        for i in range(5):

            self.events.append({
                "id": str(i),
                "time": f"2026-12-23T10:0{i}:00Z",
                "user": "TestUser",
                "host": "TestLaptop",
                "ip": "-",
                "logon": "2",
                "result": "failure"
            })

    def test_repeated_failures(self):

        alerts = detect_repeated_failures(self.events)

        self.assertEqual(len(alerts), 1)

    def test_below_threshold(self):

        alerts = detect_repeated_failures(
            self.events[:3]
        )

        self.assertEqual(len(alerts), 0)

    def test_different_users(self):

        self.events[2]["user"] = "OtherUser"

        alerts = detect_repeated_failures(self.events)

        self.assertEqual(len(alerts), 0)

    def test_time_window(self):

        self.events[-1]["time"] = (
            "2026-12-23T10:10:00Z"
        )

        alerts = detect_repeated_failures(self.events)

        self.assertEqual(len(alerts), 0)

    def test_service_activity(self):

        for event in self.events:
            event["logon"] = "5"

        alerts = detect_repeated_failures(self.events)

        self.assertEqual(len(alerts), 0)

    def test_success_reset(self):

        self.events[2]["result"] = "success"

        alerts = detect_repeated_failures(self.events)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
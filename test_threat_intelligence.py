import unittest

from unittest.mock import patch, Mock

from threat_intelligence import (
    classify_ip,
    check_ip_reputation
)


class ThreatIntelligenceTests(unittest.TestCase):

    def test_loopback_ip(self):

        self.assertEqual(
            classify_ip("127.0.0.1"),
            "Loopback"
        )

    def test_private_ip(self):

        self.assertEqual(
            classify_ip("192.168.1.1"),
            "Private or special-purpose"
        )

    def test_invalid_ip(self):

        self.assertEqual(
            classify_ip("invalid-ip"),
            "Invalid"
        )

    def test_documentation_ip(self):

        result = check_ip_reputation(
            "203.0.113.9"
        )

        self.assertEqual(
            result["status"],
            "Skipped"
        )

    @patch("threat_intelligence.requests.get")
    def test_private_ip_no_external_request(
        self,
        mock_get
    ):

        check_ip_reputation("192.168.1.10")

        mock_get.assert_not_called()

    @patch("threat_intelligence.API_KEY", "test-key")
    @patch("threat_intelligence.requests.get")
    def test_high_reputation_score(self, mock_get):

        mock_response = Mock()

        mock_response.status_code = 200

        mock_response.json.return_value = {

            "data": {

                "abuseConfidenceScore": 95,

                "countryCode": "US",

                "isp": "Example Provider",

                "totalReports": 250,

                "numDistinctUsers": 47,

                "lastReportedAt":
                    "2026-12-01T10:00:00Z"

            }

        }

        mock_get.return_value = mock_response

        result = check_ip_reputation("8.8.8.8")

        self.assertEqual(result["status"], "Success")

        self.assertEqual(result["abuse_score"], 95)

        self.assertEqual(
            result["reputation"],
            "High concern"
        )

    @patch("threat_intelligence.API_KEY", "test-key")
    @patch("threat_intelligence.requests.get")
    def test_rate_limit(self, mock_get):

        mock_get.return_value.status_code = 429

        result = check_ip_reputation("8.8.8.8")

        self.assertEqual(
            result["status"],
            "Rate limited"
        )

    @patch("threat_intelligence.API_KEY", None)
    def test_missing_api_key(self):

        result = check_ip_reputation("8.8.8.8")

        self.assertEqual(
            result["status"],
            "Configuration error"
        )


if __name__ == "__main__":

    unittest.main()
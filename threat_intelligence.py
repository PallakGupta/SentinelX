import os
import ipaddress
import requests

from pathlib import Path
from dotenv import load_dotenv


ROOT = Path(__file__).resolve().parent

load_dotenv(ROOT / ".env")


API_KEY = os.getenv("ABUSEIPDB_API_KEY")

API_URL = "https://api.abuseipdb.com/api/v2/check"


# Validate and classify IP addresses

def classify_ip(ip):

    try:

        address = ipaddress.ip_address(ip)

        address = getattr(
            address,
            "ipv4_mapped",
            None
        ) or address

        if address.is_loopback:

            return "Loopback"

        if address.is_multicast:

            return "Multicast"

        if address.is_unspecified:

            return "Unspecified"

        if address.is_link_local:

            return "Link-local"

        if address.is_reserved:

            return "Reserved"

        if not address.is_global:

            return "Private or special-purpose"

        return "Public"

    except (ValueError, TypeError):

        return "Invalid"


# Retrieve IP reputation

def check_ip_reputation(ip):

    classification = classify_ip(ip)

    if classification != "Public":

        return {

            "ip": ip,

            "classification": classification,

            "status": "Skipped",

            "message": (
                "External reputation lookup is "
                "unavailable for this address type."
            )

        }

    if not API_KEY:

        return {

            "ip": ip,

            "status": "Configuration error",

            "message": "AbuseIPDB API key missing."

        }

    headers = {

        "Accept": "application/json",

        "Key": API_KEY

    }

    params = {

        "ipAddress": ip,

        "maxAgeInDays": 90

    }

    try:

        response = requests.get(

            API_URL,

            headers=headers,

            params=params,

            timeout=10,

            allow_redirects=False

        )

        if response.status_code == 429:

            return {

                "ip": ip,

                "status": "Rate limited",

                "message": "API request limit reached."

            }

        if response.status_code in (401, 403):

            return {

                "ip": ip,

                "status": "Authentication error",

                "message": "Check API credentials."

            }

        if response.status_code != 200:

            return {

                "ip": ip,

                "status": "API error",

                "message": (
                    f"Service returned HTTP "
                    f"{response.status_code}"
                )

            }

        data = response.json()["data"]

        score = data["abuseConfidenceScore"]

        if not isinstance(score, int):

            raise ValueError("Invalid score")

        if not 0 <= score <= 100:

            raise ValueError("Score outside range")

        # Local triage categories

        if score >= 75:

            reputation = "High concern"

        elif score >= 25:

            reputation = "Moderate concern"

        elif score > 0:

            reputation = "Low reported concern"

        else:

            reputation = "No reported confidence"

        return {

            "ip": ip,

            "status": "Success",

            "classification": classification,

            "abuse_score": score,

            "reputation": reputation,

            "country": data.get(
                "countryCode"
            ) or "Unknown",

            "isp": data.get(
                "isp"
            ) or "Unknown",

            "domain": data.get(
                "domain"
            ) or "Unknown",

            "total_reports": data.get(
                "totalReports"
            ),

            "distinct_reporters": data.get(
                "numDistinctUsers"
            ),

            "last_reported": data.get(
                "lastReportedAt"
            ),

            "source": "AbuseIPDB"

        }

    except requests.exceptions.Timeout:

        return {

            "ip": ip,

            "status": "Timeout",

            "message": "Reputation service timed out."

        }

    except requests.exceptions.RequestException:

        return {

            "ip": ip,

            "status": "Connection error",

            "message": "Unable to reach reputation service."

        }

    except (ValueError, KeyError, TypeError):

        return {

            "ip": ip,

            "status": "Invalid response",

            "message": "Unexpected API response."

        }
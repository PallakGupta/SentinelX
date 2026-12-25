# SentinelX MITRE ATT&CK Mapping Engine


MITRE_RULES = {

    "Repeated authentication failures": {

        "rule_id": "SX-001",

        "technique_id": "T1110",

        "technique_name": "Brute Force",

        "tactic": "Credential Access",

        "severity": "Medium",

        "description": (
            "Multiple failed authentication attempts "
            "were detected for the same account, "
            "host and logon type within five minutes."
        ),

        "false_positives": [

            "User entering an incorrect password",

            "Recently changed credentials",

            "Authentication configuration issues"

        ],

        "recommendations": [

            "Verify the affected account.",

            "Review authentication timestamps.",

            "Check the associated device.",

            "Review relevant authentication history.",

            "Escalate unexplained activity for investigation."

        ],

        "reference": (
            "https://attack.mitre.org/techniques/T1110/"
        )
    },


    "Failures followed by success": {

        "rule_id": "SX-002",

        "technique_id": "T1110",

        "technique_name": "Brute Force",

        "tactic": "Credential Access",

        "severity": "High",

        "description": (
            "Repeated failed authentication attempts "
            "were followed by a successful login "
            "from the same IP address for the same "
            "account and destination host."
        ),

        "related_technique": {

            "id": "T1078",

            "name": "Valid Accounts",

            "tactic": "Initial Access",

            "condition": (
                "Investigate if evidence suggests "
                "unauthorised use of the successful session."
            ),

            "reference": (
                "https://attack.mitre.org/techniques/T1078/"
            )

        },

        "false_positives": [

            "Legitimate user forgot their password",

            "User corrected a typing error",

            "Authentication resolved after a password reset"

        ],

        "recommendations": [

            "Verify the identity of the account owner.",

            "Confirm whether the user recognises the login.",

            "Review MFA records if available.",

            "Inspect subsequent account activity.",

            "Check whether sensitive resources were accessed.",

            "Escalate if the session is unauthorised."

        ],

        "reference": (
            "https://attack.mitre.org/techniques/T1110/"
        )
    }

}


def enrich_alert(alert):

    enriched = alert.copy()

    rule_name = enriched.get(
        "rule",
        "Failures followed by success"
    )

    mapping = MITRE_RULES.get(rule_name)

    if mapping:

        enriched["rule"] = rule_name

        enriched["mitre"] = mapping

        enriched["severity"] = enriched.get(
            "severity",
            mapping["severity"]
        )

    else:

        enriched["mitre"] = None

    return enriched


def enrich_alerts(alerts):

    return [

        enrich_alert(alert)

        for alert in alerts

    ]
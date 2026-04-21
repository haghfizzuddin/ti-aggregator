"""
AbuseIPDB feed adapter — blacklisted IPs with confidence ≥ threshold.
Feed: https://api.abuseipdb.com/api/v2/blacklist
Requires API key: set ABUSEIPDB_API_KEY environment variable.
Free tier: 1,000 requests/day; blacklist endpoint available on free plan.
"""
import os
from datetime import datetime, timezone

import requests

from schema import IOC

SOURCE = "abuseipdb"
API_URL = "https://api.abuseipdb.com/api/v2/blacklist"


def fetch(confidence_minimum: int = 90, limit: int = 1000) -> list[IOC]:
    api_key = os.environ.get("ABUSEIPDB_API_KEY", "")
    if not api_key:
        raise EnvironmentError("ABUSEIPDB_API_KEY environment variable not set")

    resp = requests.get(
        API_URL,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"confidenceMinimum": confidence_minimum, "limit": limit},
        timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()

    iocs: list[IOC] = []
    for entry in data.get("data", []):
        try:
            first_seen = datetime.fromisoformat(
                entry.get("lastReportedAt", "").rstrip("Z")
            ).replace(tzinfo=timezone.utc)
        except (ValueError, AttributeError):
            first_seen = datetime.now(tz=timezone.utc)

        confidence = entry.get("abuseConfidenceScore", 0) / 100.0
        categories = entry.get("categories", [])

        iocs.append(IOC(
            value=entry["ipAddress"],
            ioc_type="ip",
            source=SOURCE,
            first_seen=first_seen,
            tags=[str(c) for c in categories],
            confidence=confidence,
            threat_type=_infer_threat(categories),
        ))

    return iocs


_CATEGORY_MAP = {
    3: "fraud", 4: "ddos", 5: "ftp_brute", 6: "ping_scan",
    7: "port_scan", 9: "fraud", 10: "open_proxy", 11: "web_spam",
    12: "email_spam", 13: "blog_spam", 14: "vpn_ip", 15: "port_scan",
    16: "hacking", 17: "sql_injection", 18: "spoofing", 19: "brute_force",
    20: "bad_bot", 21: "iot_targeted", 22: "web_attack",
}


def _infer_threat(categories: list[int]) -> str:
    for cat in categories:
        if cat in _CATEGORY_MAP:
            return _CATEGORY_MAP[cat]
    return "abuse"

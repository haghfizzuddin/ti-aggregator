"""
AlienVault OTX feed adapter — subscribed pulses with IOC extraction.
API: https://otx.alienvault.com/api/v1/pulses/subscribed
Requires API key: set OTX_API_KEY environment variable.
Free account available at https://otx.alienvault.com/
"""
import os
from datetime import datetime, timezone

import requests

from schema import IOC

SOURCE = "otx"
API_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"

_OTX_TYPE_MAP = {
    "IPv4":      "ip",
    "IPv6":      "ip",
    "domain":    "domain",
    "hostname":  "domain",
    "URL":       "url",
    "FileHash-MD5":    "hash_md5",
    "FileHash-SHA256": "hash_sha256",
    "email":     "email",
}


def fetch(page_limit: int = 3) -> list[IOC]:
    api_key = os.environ.get("OTX_API_KEY", "")
    if not api_key:
        raise EnvironmentError("OTX_API_KEY environment variable not set")

    headers = {"X-OTX-API-KEY": api_key}
    iocs: list[IOC] = []
    url = API_URL

    for _ in range(page_limit):
        resp = requests.get(url, headers=headers, timeout=30)
        resp.raise_for_status()
        data = resp.json()

        for pulse in data.get("results", []):
            pulse_name = pulse.get("name", "")
            tags = pulse.get("tags", [])
            try:
                first_seen = datetime.fromisoformat(
                    pulse.get("created", "").rstrip("Z")
                ).replace(tzinfo=timezone.utc)
            except (ValueError, AttributeError):
                first_seen = datetime.now(tz=timezone.utc)

            for indicator in pulse.get("indicators", []):
                ioc_type = _OTX_TYPE_MAP.get(indicator.get("type", ""))
                if not ioc_type:
                    continue

                iocs.append(IOC(
                    value=indicator["indicator"],
                    ioc_type=ioc_type,
                    source=SOURCE,
                    first_seen=first_seen,
                    tags=tags,
                    confidence=0.70,
                    threat_type=_infer_threat(tags, pulse_name),
                    reference_url=f"https://otx.alienvault.com/pulse/{pulse.get('id', '')}",
                ))

        url = data.get("next")
        if not url:
            break

    return iocs


def _infer_threat(tags: list[str], pulse_name: str) -> str:
    combined = " ".join(tags + [pulse_name]).lower()
    for keyword in ("phishing", "malware", "ransomware", "c2", "botnet", "spam", "fraud"):
        if keyword in combined:
            return keyword
    return "threat"

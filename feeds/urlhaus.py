"""
URLhaus feed adapter — abuse.ch URLhaus recent URLs (CSV).
Feed: https://urlhaus.abuse.ch/downloads/csv_recent/
No API key required.
"""
import csv
import io
from datetime import datetime, timezone

import requests

from schema import IOC

FEED_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
SOURCE = "urlhaus"


def fetch(limit: int = 500) -> list[IOC]:
    resp = requests.get(FEED_URL, timeout=30)
    resp.raise_for_status()

    iocs: list[IOC] = []
    reader = csv.reader(io.StringIO(resp.text))

    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        if len(row) < 8:
            continue

        # columns: id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link
        try:
            first_seen = datetime.fromisoformat(row[1]).replace(tzinfo=timezone.utc)
        except ValueError:
            first_seen = datetime.now(tz=timezone.utc)

        url_value = row[2].strip()
        threat = row[5].strip().lower() or "malware"
        tags = [t.strip() for t in row[6].split(",") if t.strip()] if row[6] else []

        iocs.append(IOC(
            value=url_value,
            ioc_type="url",
            source=SOURCE,
            first_seen=first_seen,
            tags=tags,
            confidence=0.85,
            threat_type=threat,
            reference_url=row[7].strip() if len(row) > 7 else "",
        ))

        if len(iocs) >= limit:
            break

    return iocs

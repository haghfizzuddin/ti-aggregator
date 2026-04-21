"""
Confidence scoring and deduplication.

When multiple sources report the same IOC, the merged confidence is
higher than any individual source — calculated with probabilistic OR:
  P(true | sources) = 1 - ∏(1 - P_i)

IOCs are deduplicated on (value, ioc_type). Tags and source names are merged.
"""
from collections import defaultdict
from datetime import datetime, timezone
from schema import IOC


def _prob_or(confidences: list[float]) -> float:
    p_none = 1.0
    for c in confidences:
        p_none *= (1.0 - c)
    return round(1.0 - p_none, 3)


def deduplicate_and_score(iocs: list[IOC]) -> list[IOC]:
    groups: dict[tuple, list[IOC]] = defaultdict(list)
    for ioc in iocs:
        groups[(ioc.value.lower(), ioc.ioc_type)].append(ioc)

    merged: list[IOC] = []
    for (value, ioc_type), group in groups.items():
        sources = list({i.source for i in group})
        tags    = list({t for i in group for t in i.tags})
        threat  = _pick_threat([i.threat_type for i in group])
        first_seen = min((i.first_seen for i in group), default=datetime.now(tz=timezone.utc))
        confidence = _prob_or([i.confidence for i in group])

        ref = next((i.reference_url for i in group if i.reference_url), "")

        merged.append(IOC(
            value=group[0].value,
            ioc_type=ioc_type,
            source=",".join(sorted(sources)),
            first_seen=first_seen,
            tags=sorted(tags),
            confidence=confidence,
            threat_type=threat,
            reference_url=ref,
        ))

    merged.sort(key=lambda i: i.confidence, reverse=True)
    return merged


def _pick_threat(threats: list[str]) -> str:
    priority = ["ransomware", "malware", "c2", "phishing", "botnet", "fraud", "spam", "abuse"]
    threat_set = {t.lower() for t in threats if t}
    for p in priority:
        if p in threat_set:
            return p
    return next(iter(threat_set), "unknown")

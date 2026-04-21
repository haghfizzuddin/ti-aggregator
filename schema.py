"""Canonical IOC schema shared across all feed adapters."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

IOCType = Literal["ip", "domain", "url", "hash_md5", "hash_sha256", "email"]


@dataclass
class IOC:
    value: str
    ioc_type: IOCType
    source: str
    first_seen: datetime
    tags: list[str] = field(default_factory=list)
    confidence: float = 0.5      # 0.0 – 1.0
    threat_type: str = ""        # e.g. phishing, malware, c2, spam
    reference_url: str = ""

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "ioc_type": self.ioc_type,
            "source": self.source,
            "first_seen": self.first_seen.isoformat(),
            "tags": self.tags,
            "confidence": round(self.confidence, 3),
            "threat_type": self.threat_type,
            "reference_url": self.reference_url,
        }

# TI Feed Aggregator

Pulls IOCs from open threat intelligence feeds, normalises them into a common schema, deduplicates across sources, and re-scores confidence using probabilistic corroboration.

## Supported feeds

| Feed       | IOC types          | API key required |
|------------|--------------------|------------------|
| URLhaus    | URL, domain        | No               |
| AbuseIPDB  | IP                 | Yes (free tier)  |
| OTX        | IP, domain, URL, hash, email | Yes (free account) |

## Common IOC schema

Every IOC from every feed is normalised to:

```json
{
  "value":         "http://malicious.tk/payload",
  "ioc_type":      "url",
  "source":        "urlhaus",
  "first_seen":    "2024-01-15T10:22:00+00:00",
  "tags":          ["malware", "emotet"],
  "confidence":    0.850,
  "threat_type":   "malware",
  "reference_url": "https://urlhaus.abuse.ch/url/12345/"
}
```

When the same IOC appears in multiple feeds, sources are merged and confidence is recalculated using probabilistic OR so corroboration raises the score without exceeding 1.0.

## Quick start

```bash
pip install -r requirements.txt

# URLhaus — no key needed
python cli.py run --feeds urlhaus --output iocs.json

# Multiple feeds (set env vars first)
export ABUSEIPDB_API_KEY=your_key
export OTX_API_KEY=your_key
python cli.py run --feeds urlhaus abuseipdb otx --output iocs.csv

# Filter by confidence
python cli.py run --feeds urlhaus --min-confidence 0.8

# List available feeds and their env vars
python cli.py feeds
```

## Confidence scoring

Individual source confidence values (set per feed based on data quality):

| Feed      | Base confidence |
|-----------|----------------|
| URLhaus   | 0.85           |
| AbuseIPDB | score / 100    |
| OTX       | 0.70           |

Multi-source confidence uses probabilistic OR: `P = 1 - ∏(1 - Pᵢ)`

Example: URLhaus (0.85) + OTX (0.70) → `1 - (0.15 × 0.30)` = **0.955**

## Adding a feed

1. Create `feeds/myfeed.py` with a `fetch(limit=500) -> list[IOC]` function
2. Map the feed's fields to the `IOC` dataclass from `schema.py`
3. Add an entry to `AVAILABLE_FEEDS` in `cli.py`

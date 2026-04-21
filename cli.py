#!/usr/bin/env python3
"""
TI Aggregator CLI — pull IOCs from open threat feeds, normalise, score, export.

Usage examples:
  python cli.py run --feeds urlhaus                       # no key needed
  python cli.py run --feeds urlhaus abuseipdb otx         # requires env vars
  python cli.py run --feeds urlhaus --output iocs.json
  python cli.py run --feeds urlhaus --output iocs.csv --limit 200
"""
import argparse
import csv
import json
import os
import sys
from datetime import datetime, timezone

from schema import IOC
from scorer import deduplicate_and_score

AVAILABLE_FEEDS = {
    "urlhaus":   ("feeds.urlhaus",   "fetch", {}),
    "abuseipdb": ("feeds.abuseipdb", "fetch", {}),
    "otx":       ("feeds.otx",       "fetch", {}),
}


def _load_feed(name: str, limit: int) -> list[IOC]:
    module_path, func_name, _ = AVAILABLE_FEEDS[name]
    import importlib
    mod = importlib.import_module(module_path)
    func = getattr(mod, func_name)
    kwargs = {"limit": limit} if "limit" in func.__code__.co_varnames else {}
    return func(**kwargs)


def _to_csv(iocs: list[IOC], path: str) -> None:
    fieldnames = ["value", "ioc_type", "source", "confidence", "threat_type",
                  "first_seen", "tags", "reference_url"]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for ioc in iocs:
            row = ioc.to_dict()
            row["tags"] = "|".join(row["tags"])
            w.writerow(row)


def main() -> None:
    parser = argparse.ArgumentParser(description="TI Feed Aggregator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Fetch, normalise and export IOCs")
    p_run.add_argument(
        "--feeds", nargs="+", choices=list(AVAILABLE_FEEDS), default=["urlhaus"],
        help="Which feeds to pull (default: urlhaus)",
    )
    p_run.add_argument(
        "--limit", type=int, default=500,
        help="Max IOCs per feed before deduplication (default: 500)",
    )
    p_run.add_argument(
        "--output", default="-",
        help="Output file (.json or .csv). Use - for stdout JSON (default)",
    )
    p_run.add_argument(
        "--min-confidence", type=float, default=0.0,
        help="Only include IOCs with confidence ≥ this value (0.0–1.0)",
    )

    sub.add_parser("feeds", help="List available feeds and required env vars")

    args = parser.parse_args()

    if args.cmd == "feeds":
        print("Available feeds:")
        env_vars = {
            "urlhaus":   "(no API key required)",
            "abuseipdb": "ABUSEIPDB_API_KEY",
            "otx":       "OTX_API_KEY",
        }
        for name, var in env_vars.items():
            print(f"  {name:<12} {var}")
        return

    all_iocs: list[IOC] = []
    for feed_name in args.feeds:
        print(f"[{feed_name}] fetching…", file=sys.stderr)
        try:
            iocs = _load_feed(feed_name, args.limit)
            print(f"[{feed_name}] {len(iocs)} IOCs retrieved", file=sys.stderr)
            all_iocs.extend(iocs)
        except EnvironmentError as e:
            print(f"[{feed_name}] skipped: {e}", file=sys.stderr)
        except Exception as e:
            print(f"[{feed_name}] error: {e}", file=sys.stderr)

    merged = deduplicate_and_score(all_iocs)

    if args.min_confidence > 0:
        merged = [i for i in merged if i.confidence >= args.min_confidence]

    print(f"Total IOCs after dedup/score: {len(merged)}", file=sys.stderr)

    ext = os.path.splitext(args.output)[1].lower()

    if args.output == "-":
        print(json.dumps([i.to_dict() for i in merged], indent=2))
    elif ext == ".csv":
        _to_csv(merged, args.output)
        print(f"Wrote {len(merged)} IOCs → {args.output}", file=sys.stderr)
    else:
        with open(args.output, "w") as f:
            json.dump([i.to_dict() for i in merged], f, indent=2)
        print(f"Wrote {len(merged)} IOCs → {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()

"""IP enrichment script that copes with an unreliable server.

Reads an IP list, skips malformed and private entries, looks up the rest
with a timeout and writes one JSON record per input line plus a summary.

    python enrich_practice.py practice_ips.txt --timeout 2 --fail-rate 3
"""

import argparse
import ipaddress
import json
import sys
from collections import Counter

import requests

BASE_URL = "http://127.0.0.1:8000"
TIMEOUT = 2.0


def load_ips(path):
    """One IP per line; anything after '#' and blank lines are skipped."""
    ips = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                ips.append(line)
    return ips


def classify(ip_text):
    """Return 'malformed', 'private' or 'public'."""
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return "malformed"
    return "private" if addr.is_private else "public"


def enrich_one(ip, timeout, fail_rate):
    """Look up one public IP. Always returns a record, never raises."""
    if fail_rate > 0:
        params = {"fail_rate": fail_rate}
    else:
        params = None
    try:
        r = requests.get(f"{BASE_URL}/json/{ip}", timeout=timeout, params=params)
        r.raise_for_status()
    except requests.exceptions.Timeout:
        return {"ip": ip, "enriched": False, "reason": "timeout"}
    except requests.RequestException:
        return {"ip": ip, "enriched": False, "reason": "lookup_failed"}

    data = r.json()
    if data.get("status") != "success":
        return {"ip": ip, "enriched": False, "reason": data.get("message", "api_failure")}

    return {
        "ip": ip,
        "enriched": True,
        "country": data["country"],
        "countryCode": data["countryCode"],
        "city": data["city"],
        "isp": data["isp"],
        "org": data["org"],
        "lat": data["lat"],
        "lon": data["lon"],
    }


def main():
    parser = argparse.ArgumentParser(description="Enrich a list of IPs.")
    parser.add_argument("input", help="file with one IP per line")
    parser.add_argument("-o", "--output", default="enriched_ips.json")
    parser.add_argument("--fail-rate", type=int, default=0, help="ask the server to fail 1 in N lookups")
    parser.add_argument("--timeout", type=float, default=2.0, help="timeout for API requests in seconds")
    args = parser.parse_args()

    records = []
    for ip in load_ips(args.input):
        kind = classify(ip)
        if kind in ("malformed", "private"):
            records.append({"ip": ip, "enriched": False, "reason": kind})
        else:
            records.append(enrich_one(ip, args.timeout, args.fail_rate))

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)

    print(f"[+] Wrote {args.output} ({len(records)} records)")
    counts = Counter()
    for reg in records:
        if reg["enriched"]:
            counts["enriched"] += 1
        else:
            counts[reg["reason"]] += 1
    print(f"[+] Summary: {dict(counts)}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Fixed version of the IP enrichment script.

Reads a list of IPs (one per line, '#' starts a comment), looks each one
up on the threat API and writes the results to enriched_ips.json.

    python fixed_enrich.py practice_ips.txt
"""

import json
import sys

import requests

BASE_URL = "http://127.0.0.1:8000"


def load_ips(path):
    """Same file-loading convention as class 04: one IP per line, '#'
    starts a comment, blank lines skipped."""
    ips = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                ips.append(line)
    return ips


def enrich_one(ip):
    try:
        r = requests.get(f"{BASE_URL}/json/{ip}", timeout=2.0)
    except requests.exceptions.Timeout:
        return {"ip": ip, "enriched": False, "reason": "timeout"}
    except requests.exceptions.RequestException:    
        return {"ip": ip, "enriched": False, "reason": "lookup_failed"}
    if r.status_code != 200:
        return {"ip": ip, "enriched": False, "reason": "lookup_failed"}
    data = r.json()
    if data.get("status") != "success":
        return {"ip": ip, "enriched": False, "reason": "lookup_failed"}
    if r.status_code == 200 and data.get("status") == "success":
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
    return {"ip": ip, "enriched": False, "reason": "lookup_failed"}


def main():
    if len(sys.argv) < 2:
        print("usage: python fixed_enrich.py <ip_list_file>")
        return 1

    records = []
    for ip in load_ips(sys.argv[1]):
        records.append(enrich_one(ip))

    with open("enriched_ips.json", "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)

    print(f"[+] Wrote enriched_ips.json ({len(records)} records)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

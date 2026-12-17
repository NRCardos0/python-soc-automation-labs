import ipaddress
import json
import sys
import requests

BASE = "http://127.0.0.1:8000"


def load_lines(path):
    # Cleans the line and adds only the ips
    ip_list = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                ip_list.append(line)
    return ip_list


def lookup_ip(ip):
    # Checks if the HTTP request was successful
    try:
        r = requests.get(f"{BASE}/json/{ip}", timeout=3.0)
        r.raise_for_status()
        data = r.json()
    except requests.RequestException:
        return {"ip": ip, "enriched": False, "reason": "lookup_failed"}

    # Confirms the status response of the API
    if data.get("status") != "success":
        return {"ip": ip, "enriched": False, "reason": data.get("message")}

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
    if len(sys.argv) < 2:
        print("Instruction: python enrich_ips.py <file> [-o output.json]")
        sys.exit(1)

    file = sys.argv[1]
    output = "enriched_ips.json"
    if len(sys.argv) == 4 and sys.argv[2] == "-o":
        output = sys.argv[3]

    records = []
    enriched = 0
    failed = 0
    private = 0
    malformed = 0

    for ip in load_lines(file):
        # Validate IP before querying the API
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            records.append({"ip": ip, "enriched": False, "reason": "malformed"})
            malformed += 1
            continue

        if not addr.is_global:
            records.append({"ip": ip, "enriched": False, "reason": "private"})
            private += 1
            continue

        rec = lookup_ip(ip)
        records.append(rec)
        if rec["enriched"]:
            enriched += 1
        else:
            failed += 1

    with open(output, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)

    print(f"[*] Processed {len(records)} IPs")
    print(f"[*] enriched={enriched} failed={failed} private={private} malformed={malformed}")
    print(f"[+] Wrote {output}")


if __name__ == "__main__":
    main()

import csv
import datetime as dt
import os
import re
import ssl
from collections import Counter
import requests
from cryptography import x509
from dotenv import load_dotenv

FIELDS = ["name", "port", "days_left", "verified", "reason", "severity"]

def read_inventory(path):
    # Read the devices from the inventory file
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                name, target = line.split()
                host, port = target.rsplit(":", 1)
                yield name, host, int(port)

def get_days_left(host, port):
    # Days left on the certificate, negative if it already expired
    pem = ssl.get_server_certificate((host, port), timeout=5)
    cert = x509.load_pem_x509_certificate(pem.encode())
    now = dt.datetime.now(dt.timezone.utc)
    return (cert.not_valid_after_utc - now).days

def get_severity(row):
    if row["days_left"] < 0:
        return "critical"
    if row["verified"] == "no":
        return "high"
    if row["days_left"] < 30:
        return "medium"
    return "ok"

def audit(session, name, host, port):
    row = dict.fromkeys(FIELDS, "")
    row.update(name=name, port=port)
    try:
        row["days_left"] = get_days_left(host, port)
    except OSError as e:
        # the device does not answer
        row["reason"] = str(e)
        row["severity"] = "unreachable"
        return row
    try:
        r = session.get(f"https://{host}:{port}/api/health", timeout=5)
        r.raise_for_status()
        row["verified"] = "yes"
    except requests.exceptions.SSLError as e:
        row["verified"] = "no"
        m = re.search(r"verify failed: (.+?) \(_ssl", str(e))
        row["reason"] = m.group(1) if m else "other SSL error"
    row["severity"] = get_severity(row)
    return row

def main():
    load_dotenv()
    with requests.Session() as s:
        s.verify = "pki/lab-ca.pem"
        s.auth = (os.getenv("FW_USER"), os.getenv("FW_PASSWORD"))
        rows = [audit(s, *device) for device in read_inventory("inventory.txt")]

    with open("cert_audit.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    for row in rows:
        print(f"{row['name']:<15} {row['severity']:<12} {row['days_left']!s:>5}  {row['reason']}")
    counts = Counter(row["severity"] for row in rows)
    print(", ".join(f"{k} {counts[k]}" for k in ("critical", "high", "medium", "ok", "unreachable")))

main()

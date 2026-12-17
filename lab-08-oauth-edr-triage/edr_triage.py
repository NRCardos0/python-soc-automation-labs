import json
import os
import sys
from datetime import datetime, timezone
import requests
from dotenv import load_dotenv
from token_auth import TokenAuth, TokenError

load_dotenv()
BASE = os.getenv("FALCONRY_URL")
CID = os.getenv("FALCONRY_CLIENT_ID")
SECRET = os.getenv("FALCONRY_CLIENT_SECRET")

if not BASE or not CID or not SECRET:
    sys.exit("Missing setting in .env (FALCONRY_URL, FALCONRY_CLIENT_ID, FALCONRY_CLIENT_SECRET)")

TOKEN_URL = f"{BASE}/oauth2/token"
MAX_PAGES = 10

read_auth = TokenAuth(TOKEN_URL, CID, SECRET, "detections:read")
write_auth = TokenAuth(TOKEN_URL, CID, SECRET, "detections:write")

try:
    with requests.Session() as s:
        s.auth = read_auth

        #Collect the IDs page by page
        ids = []
        params = {"filter": "status:'new'", "limit": 25}
        for page in range(MAX_PAGES):
            r = s.get(f"{BASE}/detects/queries/detects", params=params, timeout=10)
            r.raise_for_status()
            data = r.json()
            ids += data["resources"]
            after = data["meta"]["pagination"].get("after")
            if not after:
                break
            params["after"] = after

        #Get the details, 20 at a time
        detections = []
        for i in range(0, len(ids), 20):
            r = s.post(f"{BASE}/detects/entities/summaries/GET/v1",
                       json={"ids": ids[i:i + 20]}, timeout=10)
            r.raise_for_status()
            detections += r.json()["resources"]

        #Decide the new status
        groups = {"in_progress": [], "false_positive": []}
        for d in detections:
            if d["severity"] in ("high", "critical"):
                d["status"] = "in_progress"
            else:
                d["status"] = "false_positive"
            groups[d["status"]].append(d["id"])

        #One PATCH per status, with the write token
        comments = {"in_progress": "triage: needs analyst", "false_positive": "triage: benign"}
        for status, group in groups.items():
            if group:
                r = s.patch(f"{BASE}/detects/entities/detects/v2",
                            json={"ids": group, "status": status, "comment": comments[status]},
                            auth=write_auth, timeout=10)
                r.raise_for_status()

        stats = s.get(f"{BASE}/debug/token-stats", timeout=10).json()

except TokenError as e:
    sys.exit(f"Token error: {e}")
except requests.RequestException as e:
    sys.exit(f"Request failed: {e}")

#Report
report = {
    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "total": len(detections),
    "by_status": {s: len(g) for s, g in groups.items()},
    "token_requests": stats["token_requests"],
    "detections": [{"id": d["id"], "hostname": d["hostname"],
                    "severity": d["severity"], "status": d["status"]} for d in detections],
}
with open("triage_report.json", "w") as f:
    json.dump(report, f, indent=2)

print("detections:", report["total"])
print("by status:", report["by_status"])
print("token requests:", report["token_requests"])

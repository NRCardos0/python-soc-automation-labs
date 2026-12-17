import os
import time
import requests
from dotenv import load_dotenv
from token_auth import TokenAuth

load_dotenv()
BASE = os.getenv("FALCONRY_URL")

requests.post(f"{BASE}/debug/reset", timeout=10)

statuses = set()
with requests.Session() as s:
    s.auth = TokenAuth(f"{BASE}/oauth2/token", os.getenv("FALCONRY_CLIENT_ID"),
                       os.getenv("FALCONRY_CLIENT_SECRET"), "detections:read")
    for i in range(20):
        r = s.get(f"{BASE}/detects/queries/detects", params={"limit": 1}, timeout=10)
        statuses.add(r.status_code)
        time.sleep(1.5)

print("status codes:", statuses)
print("stats:", requests.get(f"{BASE}/debug/token-stats", timeout=10).json())

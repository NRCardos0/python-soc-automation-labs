import os
import requests
from dotenv import load_dotenv
from token_auth import TokenAuth

load_dotenv()
BASE = os.getenv("FALCONRY_URL")
URL = f"{BASE}/detects/queries/detects"

requests.post(f"{BASE}/debug/reset", timeout=10)

auth = TokenAuth(f"{BASE}/oauth2/token", os.getenv("FALCONRY_CLIENT_ID"),
                 os.getenv("FALCONRY_CLIENT_SECRET"), "detections:read")
try:
    with requests.Session() as s:
        s.auth = auth
        for i in range(1, 7):
            if i == 4:
                #Revoke the token in the middle of the run
                requests.post(f"{BASE}/oauth2/revoke", data={"token": auth.access_token}, timeout=10)
                print("token revoked")
            r = s.get(URL, params={"limit": 1}, timeout=10)
            note = " (retried after a 401)" if r.history else ""
            print(f"call {i}: {r.status_code}{note}")
finally:
    old_token = auth.access_token
    auth.close()
    print("token revoked at the end")

#The old token should not work anymore
r = requests.get(URL, headers={"Authorization": f"Bearer {old_token}"}, timeout=10)
print("old token after close():", r.status_code, r.json()["errors"][0]["message"])
print("stats:", requests.get(f"{BASE}/debug/token-stats", timeout=10).json())

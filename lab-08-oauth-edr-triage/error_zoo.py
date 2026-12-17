import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()
BASE = os.getenv("FALCONRY_URL")
CID = os.getenv("FALCONRY_CLIENT_ID")
SECRET = os.getenv("FALCONRY_CLIENT_SECRET")
TOKEN_URL = f"{BASE}/oauth2/token"
GRANT = {"grant_type": "client_credentials"}

def show(label, r):
    body = r.json()
    #Token endpoint
    if "error" in body:
        error = body["error"]
    #API
    else:
        error = body["errors"][0]["message"]
    print(f"{label}: {r.status_code} | {error} | WWW-Authenticate: {r.headers.get('WWW-Authenticate', '-')}")

#Wrong secret
show("wrong secret", requests.post(TOKEN_URL, data=GRANT, auth=(CID, "wrong"), timeout=10))

#Json= instead of data=
show("json instead of data", requests.post(TOKEN_URL, json=GRANT, auth=(CID, SECRET), timeout=10))

#No token at all
show("no token", requests.get(f"{BASE}/detects/queries/detects", timeout=10))

#Token that lives 3 seconds, used after 4
short = requests.post(f"{TOKEN_URL}?ttl=3", data=GRANT, auth=(CID, SECRET), timeout=10).json()["access_token"]
time.sleep(4)
show("expired token", requests.get(f"{BASE}/detects/queries/detects",
                                   headers={"Authorization": f"Bearer {short}"}, timeout=10))

#Read token on the PATCH endpoint
read = requests.post(TOKEN_URL, data={**GRANT, "scope": "detections:read"},
                     auth=(CID, SECRET), timeout=10).json()["access_token"]
show("read token on PATCH", requests.patch(f"{BASE}/detects/entities/detects/v2",
                                           json={"ids": ["ldt:0001"], "status": "in_progress"},
                                           headers={"Authorization": f"Bearer {read}"}, timeout=10))
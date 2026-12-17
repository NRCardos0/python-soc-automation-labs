import base64
import json
import os
import requests
from dotenv import load_dotenv

load_dotenv()
BASE = os.getenv("FALCONRY_URL")
CID = os.getenv("FALCONRY_CLIENT_ID")
SECRET = os.getenv("FALCONRY_CLIENT_SECRET")
TOKEN_URL = f"{BASE}/oauth2/token"

#Credentials in the form body
form = {"grant_type": "client_credentials", "client_id": CID,
        "client_secret": SECRET, "scope": "detections:read"}
r = requests.post(TOKEN_URL, data=form, timeout=10)
body = r.json()
print("form body:", r.status_code, body["token_type"], "expires_in", body["expires_in"], body["scope"])
print("token starts:", body["access_token"][:20] + "...")

#Credentials as Basic auth, then without scope
r = requests.post(TOKEN_URL, data={"grant_type": "client_credentials", "scope": "detections:read"},
                  auth=(CID, SECRET), timeout=10)
print("basic auth:", r.status_code, r.json()["scope"])

r = requests.post(TOKEN_URL, data={"grant_type": "client_credentials"}, auth=(CID, SECRET), timeout=10)
print("no scope asked:", r.status_code, r.json()["scope"])
token = r.json()["access_token"]

# Read the payload (it is only base64, not encrypted)
def decode(part):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))

payload = decode(token.split(".")[1])
print("sub:", payload["sub"], "| scope:", payload["scope"], "| iat:", payload["iat"], "| exp:", payload["exp"])

# Call the API with the token
r = requests.get(f"{BASE}/detects/queries/detects", params={"limit": 5},
                 headers={"Authorization": f"Bearer {token}"}, timeout=10)
print("API call:", r.status_code, r.json()["resources"])

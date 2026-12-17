import os
import sys
import requests
from dotenv import load_dotenv

load_dotenv()
FW_URL = os.getenv("FW_URL", "https://localhost:8441")
USER = os.getenv("FW_USER")
PASSWORD = os.getenv("FW_PASSWORD")

if not USER or not PASSWORD:
    sys.exit("FW_USER / FW_PASSWORD missing: create .env from .env.example")

try:
    r = requests.get(f"{FW_URL}/api/health", auth=(USER, PASSWORD),
                     verify="pki/lab-ca.pem", timeout=10)
    r.raise_for_status()
except requests.exceptions.SSLError:
    sys.exit(f"{FW_URL}: certificate not trusted, refusing to send credentials")
info = r.json()
print(f"{info['device']}: firmware {info['firmware']}, status {info['status']}")

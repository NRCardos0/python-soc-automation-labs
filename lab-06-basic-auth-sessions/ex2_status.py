import os
import sys
import requests
from dotenv import load_dotenv

load_dotenv()
url = os.getenv("LOGVAULT_URL", "http://127.0.0.1:8000")
analyst_pw = os.getenv("LOGVAULT_PASSWORD")
viewer_pw = os.getenv("VIEWER_PASSWORD")
lockme_pw = os.getenv("LOCKME_PASSWORD")

if not analyst_pw or not viewer_pw or not lockme_pw:
    sys.exit("[!] Falta LOGVAULT_PASSWORD, VIEWER_PASSWORD ou LOCKME_PASSWORD no .env")

# Os 4 conjuntos de credenciais
credentials = [
    ("none", None),
    ("analyst, wrong pw", ("analyst", "password-errada")),
    ("viewer", ("viewer", viewer_pw)),
    ("analyst", ("analyst", analyst_pw)),
]
endpoints = ["/api/whoami", "/api/admin/users"]

# Verifica os acessos por credencial
for name, auth in credentials:
    for ep in endpoints:
        r = requests.get(url + ep, auth=auth, timeout=5)
        has_www = "yes" if "WWW-Authenticate" in r.headers else "no"
        if r.status_code == 200:
            detail = "-"
        else:
            detail = r.json()["detail"]
        print(f"{name:20} {ep:18} {r.status_code}  {has_www:4} {detail}")

# Teste de bloqueio de conta na conta 'lockme'
print("\n--- lockout ---")
for attempt in range(1, 8):
    r = requests.get(f"{url}/api/whoami", auth=("lockme", "errada"), timeout=5)
    print("tentativa", attempt, ":", r.status_code)

r = requests.get(f"{url}/api/whoami", auth=("lockme", lockme_pw), timeout=5)
print("password certa:", r.status_code, r.json()["detail"])

# Teste de desbloqueio
r = requests.post(f"{url}/admin/unlock", data={"user": "lockme"}, timeout=5)
print("\nunlock:", r.json())
r = requests.get(f"{url}/api/whoami", auth=("lockme", lockme_pw), timeout=5)
print("depois do unlock:", r.status_code, r.json())

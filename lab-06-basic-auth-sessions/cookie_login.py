import os
import sys
import requests
from dotenv import load_dotenv

load_dotenv()

url = os.getenv("LOGVAULT_URL")
user = os.getenv("LOGVAULT_USER")
pw = os.getenv("LOGVAULT_PASSWORD")

if not url or not user or not pw:
    sys.exit("[!] Falta LOGVAULT_URL, LOGVAULT_USER ou LOGVAULT_PASSWORD no .env")

with requests.Session() as s:
    # Login primeiro como JSON e depois como formulário
    r = s.post(f"{url}/ui/login", json={"username": user, "password": pw}, timeout=5)
    print("login com json=:", r.status_code)

    r = s.post(f"{url}/ui/login", data={"username": user, "password": pw}, timeout=5)
    print("login com data=:", r.status_code, r.json())

    #  Mostra os cookies guardados na sessão
    for c in s.cookies:
        print("cookie:", c.name, c.domain, c.path, c.secure, c.expires,
              c.has_nonstandard_attr("HttpOnly"))

    # Dashboard
    r = s.get(f"{url}/ui/api/dashboard", timeout=5)
    data = r.json()
    print("\nauth_failures:", data["auth_failures"])
    print("top_sources:", data["top_sources"])

    # Mostra os headers que foram enviados
    print("\nheaders do dashboard:", r.request.headers)
    print("tem Cookie?", "Cookie" in r.request.headers)
    print("tem Authorization?", "Authorization" in r.request.headers)

    # Dashboard com Basic auth e sem cookies
    r2 = requests.get(f"{url}/ui/api/dashboard", auth=(user, pw), timeout=5)
    print("\ndashboard com Basic e sem cookie:", r2.status_code, r2.json())

    # Logout e tenta outra vez
    s.post(f"{url}/ui/logout", timeout=5)
    r = s.get(f"{url}/ui/api/dashboard", timeout=5)
    print("\ndepois do logout:", r.status_code, list(s.cookies))

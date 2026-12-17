import os
import sys
import requests
from dotenv import load_dotenv

load_dotenv()

url = os.getenv("LOGVAULT_URL")
user = os.getenv("LOGVAULT_USER")
password = os.getenv("LOGVAULT_PASSWORD")

if not url:
    sys.exit("[!] Missing LOGVAULT_URL in .env")
if not user:
    sys.exit("[!] Missing LOGVAULT_USER in .env")
if not password:
    sys.exit("[!] Missing LOGVAULT_PASSWORD in .env")

with requests.Session() as s:
    s.auth = (user, password)
    s.headers.update({"User-Agent": "soc-lab-06/NunoCardoso"})

    # Confirma a identidade do user
    r = s.get(f"{url}/api/whoami", timeout=5)
    print("whoami:", r.status_code, r.json())

    # Mostra os headers enviados na chamada
    print("\nheaders enviados:", r.request.headers)

    # Muda o User-Agent so numa chamada
    r = s.get(f"{url}/api/whoami", headers={"User-Agent": "override-test"}, timeout=5)
    print("\ncom override:", r.request.headers["User-Agent"])
    r = s.get(f"{url}/api/whoami", timeout=5)
    print("a seguir    :", r.request.headers["User-Agent"])

    # Portas com e sem sessão
    ports_no_session = []
    for i in range(5):
        r = requests.get(f"{url}/api/ping", auth=(user, password), timeout=5)
        ports_no_session.append(r.json()["client_port"])

    ports_session = []
    for i in range(5):
        r = s.get(f"{url}/api/ping", timeout=5)
        ports_session.append(r.json()["client_port"])

    print("\nsem session:", ports_no_session)
    print("com session:", ports_session)

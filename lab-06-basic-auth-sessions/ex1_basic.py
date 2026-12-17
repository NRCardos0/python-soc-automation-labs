import base64
import os
import sys
import requests
from dotenv import load_dotenv

load_dotenv()
url = os.getenv("LOGVAULT_URL", "http://127.0.0.1:8000")
user = os.getenv("LOGVAULT_USER")
password = os.getenv("LOGVAULT_PASSWORD")
captured = os.getenv("CAPTURED_AUTH")

if not user or not password or not captured:
    sys.exit("[!] Falta LOGVAULT_USER, LOGVAULT_PASSWORD ou CAPTURED_AUTH no .env")

# Descodifica o header que foi capturado
decoded = base64.b64decode(captured).decode()
print("decoded:", decoded)
backup_user, backup_pw = decoded.split(":", 1)
print("username:", backup_user)
print("password:", backup_pw)

# Constrói o header da conta analyst a mao
value = base64.b64encode(f"{user}:{password}".encode()).decode()
print("\nmanually done:", "Basic " + value)

# Chamar /api/whoami das duas maneiras
r1 = requests.get(f"{url}/api/whoami", headers={"Authorization": "Basic " + value}, timeout=5)
print("\nwith manual header:", r1.status_code, r1.json())

r2 = requests.get(f"{url}/api/whoami", auth=(user, password), timeout=5)
print("with auth=      :", r2.status_code, r2.json())

# Compara headers de autenticação
sent = r2.request.headers["Authorization"]
print("\nrequests sent:", sent)
print("are equal?", sent == "Basic " + value)

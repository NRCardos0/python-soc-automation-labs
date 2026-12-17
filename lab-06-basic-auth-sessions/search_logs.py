import os
import sys
import requests
from dotenv import load_dotenv

load_dotenv()

BASE_URL = os.getenv("LOGVAULT_URL")
USER = os.getenv("LOGVAULT_USER")
PASSWORD = os.getenv("LOGVAULT_PASSWORD")

if not BASE_URL or not USER or not PASSWORD:
    sys.exit("[!] Falta LOGVAULT_URL, LOGVAULT_USER ou LOGVAULT_PASSWORD no .env")

EARLIEST = "2026-10-20T00:00:00Z"
LATEST = "2026-10-21T00:00:00Z"
PAGE_SIZE = 50
MAX_PAGES = 100
TIMEOUT = 5


def search_all(session, query, use_window=True):
    events = []
    offset = 0
    for page in range(1, MAX_PAGES + 1):
        params = {"query": query, "offset": offset, "limit": PAGE_SIZE}
        if use_window:
            params["earliest"] = EARLIEST
            params["latest"] = LATEST
        resp = session.get(f"{BASE_URL}/api/search", params=params, timeout=TIMEOUT)
        if resp.status_code in (401, 403, 423):
            sys.exit(f"[!] Erro {resp.status_code}: {resp.json()['detail']}")
        resp.raise_for_status()
        data = resp.json()
        events.extend(data["results"])
        print(f"page {page}: {data['count']} events ({len(events)}/{data['total']})")
        if data["count"] == 0 or len(events) >= data["total"]:
            return events
        offset += data["count"]
    raise RuntimeError("too many pages")


with requests.Session() as s:
    s.auth = (USER, PASSWORD)

    # Pede a primeira página de resultados
    r = s.get(f"{BASE_URL}/api/search", timeout=TIMEOUT,
              params={"query": "event:auth_failure", "earliest": EARLIEST,
                      "latest": LATEST, "limit": 50})
    data = r.json()
    print("total:", data["total"], "count:", data["count"])
    print("primeiro:", data["results"][0]["timestamp"], "ultimo:", data["results"][-1]["timestamp"])

    # Print do URL
    print("\nURL:", r.url)

    # Resultado de todas as paginas
    print()
    all_events = search_all(s, "event:auth_failure")
    print("total recolhido:", len(all_events))

    # A mesma pesquisa, mas sem limite de datas
    print("\nsem janela:")
    no_window = search_all(s, "event:auth_failure", use_window=False)
    print("total sem janela:", len(no_window))

    # Provoca dois erros 400 de propósito
    r = s.get(f"{BASE_URL}/api/search", timeout=TIMEOUT,
              params={"query": "event:auth_failure", "limit": 500})
    print("\nlimit=500:", r.status_code, r.json()["detail"])
    r = s.get(f"{BASE_URL}/api/search", timeout=TIMEOUT,
              params={"query": "evnt:auth_failure"})
    print("evnt:", r.status_code, r.json()["detail"])

    # Pesquisa o j.silva com o nome entre aspas
    r = s.get(f"{BASE_URL}/api/search", timeout=TIMEOUT,
              params={"query": 'event:auth_failure user:"j.silva"',
                      "earliest": EARLIEST, "latest": LATEST})
    print("\nj.silva total:", r.json()["total"])
    print("URL:", r.url)

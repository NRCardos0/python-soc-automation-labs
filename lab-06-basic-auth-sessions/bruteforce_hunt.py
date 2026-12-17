import csv
import os
import sys
from collections import Counter
import requests
from dotenv import load_dotenv

EARLIEST = "2026-10-20T00:00:00Z"
LATEST = "2026-10-21T00:00:00Z"
THRESHOLD = 20
PAGE_SIZE = 50
MAX_PAGES = 100
TIMEOUT = 5
CSV_FILE = "bruteforce_report.csv"

# configuracao a partir do .env
load_dotenv()
BASE_URL = os.getenv("LOGVAULT_URL")
USER = os.getenv("LOGVAULT_USER")
PASSWORD = os.getenv("LOGVAULT_PASSWORD")

for name, value in [("LOGVAULT_URL", BASE_URL), ("LOGVAULT_USER", USER),
                    ("LOGVAULT_PASSWORD", PASSWORD)]:
    if not value:
        sys.exit(f"[!] {name} nao esta definido: copia o .env.example para .env")


def check_status(resp):
    # 401, 423 e 403 param logo o script, sem tentar outra vez
    if resp.status_code == 401:
        sys.exit("[!] 401: wrong credentials, check your .env")
    if resp.status_code == 423:
        sys.exit("[!] 423: account is locked, ask for it to be unlocked")
    if resp.status_code == 403:
        sys.exit(f"[!] 403: missing permission ({resp.json()['detail']})")
    resp.raise_for_status()


def search_all(session, query):
    events = []
    offset = 0
    for page in range(1, MAX_PAGES + 1):
        resp = session.get(f"{BASE_URL}/api/search", timeout=TIMEOUT,
                           params={"query": query, "earliest": EARLIEST,
                                   "latest": LATEST, "offset": offset,
                                   "limit": PAGE_SIZE})
        check_status(resp)
        data = resp.json()
        events.extend(data["results"])
        if data["count"] == 0 or len(events) >= data["total"]:
            return events
        offset += data["count"]
    raise RuntimeError("too many pages")


def main():
    with requests.Session() as s:
        s.auth = (USER, PASSWORD)

        # recolhe todas as falhas da janela
        failures = search_all(s, "event:auth_failure")

        # agrupa por IP de origem
        by_ip = {}
        for e in failures:
            ip = e["src_ip"]
            if ip not in by_ip:
                by_ip[ip] = []
            by_ip[ip].append(e)

        rows = []
        for ip, ip_events in by_ip.items():
            users = Counter(e["user"] for e in ip_events)
            top_count = max(users.values())
            top_user = sorted(u for u, n in users.items() if n == top_count)[0]
            services = sorted(set(e["service"] for e in ip_events))
            times = sorted(e["timestamp"] for e in ip_events)

            rows.append({
                "src_ip": ip,
                "failures": len(ip_events),
                "distinct_users": len(users),
                "top_user": top_user,
                "services": ";".join(services),
                "first_seen": times[0],
                "last_seen": times[-1],
            })

        # so ficam os IPs com 20 ou mais falhas
        flagged = [row for row in rows if row["failures"] >= THRESHOLD]

        for row in flagged:
            ip = row["src_ip"]

            # Pesquisa separada de auth_success para este IP
            successes = search_all(s, f"event:auth_success src_ip:{ip}")
            after = [e for e in successes if e["timestamp"] > row["first_seen"]]
            if after:
                row["success_after_failures"] = "yes"
            else:
                row["success_after_failures"] = "no"
            row["success_users"] = ";".join(sorted(set(e["user"] for e in after)))

            # Vê se o IP é conhecido na threat intel (se der 404, fica "unknown")
            r = s.get(f"{BASE_URL}/api/intel/{ip}", timeout=TIMEOUT)
            if r.status_code == 404:
                row["intel_known_bad"] = "unknown"
                row["intel_tags"] = ""
            else:
                check_status(r)
                intel = r.json()
                row["intel_known_bad"] = "yes" if intel["known_bad"] else "no"
                row["intel_tags"] = ";".join(intel["tags"])

    # Escrever o CSV, do que tem mais falhas para o que tem menos
    flagged.sort(key=lambda row: row["failures"], reverse=True)
    columns = ["src_ip", "failures", "distinct_users", "top_user", "services",
               "first_seen", "last_seen", "success_after_failures",
               "success_users", "intel_known_bad", "intel_tags"]
    with open(CSV_FILE, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(flagged)

    # Resultado
    print(f"[+] {len(failures)} failures from {len(by_ip)} source IPs; "
          f"{len(flagged)} at or above {THRESHOLD}")
    for row in flagged:
        marker = ""
        if row["success_after_failures"] == "yes":
            marker = "  <-- SUCCESS AFTER FAILURES"
        print(f"    {row['src_ip']:15} {row['failures']:3} failures  "
              f"{row['distinct_users']:2} users{marker}")
    print(f"[+] Wrote {CSV_FILE}")


# Se o servidor não responder, mostra uma mensagem simples em vez do erro todo
try:
    main()
except requests.RequestException as err:
    sys.exit(f"[!] Could not reach LogVault: {err}")
import json
import logging
import time
from datetime import datetime, timezone
import requests
from retry import PermanentError, request_with_retry

BASE = "http://127.0.0.1:8000"
MAX_WAIT = 30
MAX_SUBMITS = 3

logging.basicConfig(filename="run.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("scan_queue")

#Read the host list
def read_hosts(path="hosts.txt"):
    hosts = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                hosts.append(line)
    return hosts

#Submit a scan and wait until it finishes
def submit_and_wait(session, host):
    r = request_with_retry(session, "POST", f"{BASE}/scans", json={"host": host})
    location = r.headers["Location"]
    log.info("%s submitted -> %s", host, location)

    deadline = time.monotonic() + MAX_WAIT
    while True:
        if time.monotonic() > deadline:
            raise PermanentError(f"{host}: job not finished after {MAX_WAIT} s")
        time.sleep(float(r.headers.get("Retry-After", 1)))
        r = request_with_retry(session, "GET", BASE + location)
        log.info("%s poll -> %d %s", host, r.status_code, r.json().get("state"))
        if r.status_code == 200:
            return r.json()

#Scan one host, and submit again if the job fails (max 3 times)
def scan_host(session, host):
    for submit in range(1, MAX_SUBMITS + 1):
        body = submit_and_wait(session, host)
        if body["state"] == "done":
            return {"host": host, "status": "done", "verdict": body["verdict"],
                    "open_ports": body["open_ports"], "job_id": body["job_id"],
                    "submits": submit, "error": None}
        log.warning("%s job %s failed (%s), submit %d of %d",
                    host, body["job_id"], body.get("error"), submit, MAX_SUBMITS)
    raise PermanentError(f"{host}: failed {MAX_SUBMITS} times")

#The whole list and the report
def main():
    session = requests.Session()
    rows = []

    for host in read_hosts():
        try:
            row = scan_host(session, host)
        except PermanentError as e:
            log.error("%s error: %s", host, e)
            row = {"host": host, "status": "error", "verdict": None, "open_ports": None,
                   "job_id": None, "submits": None, "error": str(e)}
        rows.append(row)
        print(f"{host:8} {row['status']:6} {row['verdict']}")

    summary = {"done": 0, "error": 0, "clean": 0, "suspicious": 0, "malicious": 0}
    for row in rows:
        summary[row["status"]] += 1
        if row["verdict"]:
            summary[row["verdict"]] += 1

    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": summary,
        "hosts": rows,
    }
    with open("scan_results.json", "w") as f:
        json.dump(report, f, indent=4)

    print("summary:", summary)
    log.info("summary: %s", summary)

if __name__ == "__main__":
    main()

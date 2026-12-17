import time
import requests

BASE = "http://127.0.0.1:8000"
MAX_WAIT = 30

def run_scan(host):
    #Submit the scan
    r = requests.post(f"{BASE}/scans", json={"host": host}, timeout=5)
    location = r.headers.get("Location")
    print(host, "submit:", r.status_code, location, r.headers.get("Retry-After"))

    deadline = time.monotonic() + MAX_WAIT
    while True:
        #If the maximum wait has passed, give up
        if time.monotonic() > deadline:
            raise TimeoutError(f"the scan of {host} did not finish in {MAX_WAIT} s")

        #Wait as the server asked
        time.sleep(float(r.headers.get("Retry-After", 1)))

        #Ask for the job
        r = requests.get(BASE + location, timeout=5)
        print("   poll:", r.status_code, r.json().get("state"), r.headers.get("Retry-After"))

        #200 means the job is ok and has finished
        if r.status_code == 200:
            break

    #Return the final answer
    return r.json()

if __name__ == "__main__":
    requests.post(f"{BASE}/debug/reset", timeout=5)
    print(run_scan("ws-01"))
    print(run_scan("ws-06"))

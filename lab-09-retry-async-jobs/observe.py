import requests

BASE = "http://127.0.0.1:8000"

#clean start
r = requests.post(f"{BASE}/debug/reset", timeout=5)

#/flaky three times
print("--- /flaky ---")
for i in range(1, 4):
    r = requests.get(f"{BASE}/flaky?run=a", timeout=5)
    print(f"call {i}:", r.status_code, r.headers.get("Retry-After"))

#/ratelimited twice
print("--- /ratelimited ---")
for i in range(1, 3):
    r = requests.get(f"{BASE}/ratelimited?run=a", timeout=5)
    print(f"call {i}:", r.status_code, r.headers.get("Retry-After"))

#A path that does not exist
print("--- /nothing ---")
r = requests.get(f"{BASE}/nothing", timeout=5)
print(r.status_code, r.headers.get("Retry-After"), r.text)

#A host with an invalid name
print("--- POST /scans with an invalid host ---")
r = requests.post(f"{BASE}/scans", json={"host": "ws 07!"}, timeout=5)
print(r.status_code, r.headers.get("Retry-After"), r.text)

#Nothing answers on port 8999
print("--- port 8999 ---")
try:
    requests.get("http://127.0.0.1:8999/", timeout=3)
except requests.exceptions.ConnectionError as e:
    print("no answer:", type(e).__name__)

import logging
import time
import requests
from retry import PermanentError, request_with_retry

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

BASE = "http://127.0.0.1:8000"
s = requests.Session()

#Clean start
s.post(f"{BASE}/debug/reset", timeout=5)

#/flaky: 503, 503, then 200
t0 = time.monotonic()
r = request_with_retry(s, "GET", f"{BASE}/flaky?run=t")
print("flaky:", r.status_code, f"{time.monotonic() - t0:.1f} s")

#/ratelimited: 429 with Retry-After 3, then 200
t0 = time.monotonic()
r = request_with_retry(s, "GET", f"{BASE}/ratelimited?run=t")
print("ratelimited:", r.status_code, f"{time.monotonic() - t0:.1f} s")

#/nothing: 404, it must fail on the first attempt
t0 = time.monotonic()
try:
    request_with_retry(s, "GET", f"{BASE}/nothing")
except PermanentError as e:
    print("nothing: PermanentError ->", e, f"({time.monotonic() - t0:.1f} s)")

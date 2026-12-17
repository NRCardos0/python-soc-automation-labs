import logging
import time
from urllib.parse import urlparse
import requests

log = logging.getLogger("retry")

# Status codes to repeat
TRANSIENT = (429, 502, 503, 504)

class PermanentError(Exception):
    """A failure that trying again will not resolve."""

def request_with_retry(session, method, url, max_attempts=4, **kwargs):
    kwargs.setdefault("timeout", (3, 10))
    path = urlparse(url).path

    for attempt in range(1, max_attempts + 1):
        try:
            resp = session.request(method, url, **kwargs)
        except (requests.ConnectionError, requests.Timeout) as e:
            #No answer at all: transient
            resp = None
            log.info("%s %s attempt %d -> %s", method, path, attempt, type(e).__name__)
        else:
            log.info("%s %s attempt %d -> %d", method, path, attempt, resp.status_code)

        #It worked so returns the response
        if resp is not None and resp.status_code < 400:
            return resp

        # Permanent error
        if resp is not None and resp.status_code not in TRANSIENT:
            raise PermanentError(f"{method} {path} -> {resp.status_code} {resp.text}")

        #From here on it is a transient failure
        if attempt == max_attempts:
            raise PermanentError(f"{method} {path} still failing after {max_attempts} attempts")

        # Backoff: 0.5 s, 1 s, 2 s, ...
        wait = 0.5 * 2 ** (attempt - 1)
        #If the server says how long to wait, and it is longer, obey it
        if resp is not None and "Retry-After" in resp.headers:
            wait = max(wait, float(resp.headers["Retry-After"]))

        log.info("%s %s waiting %.1f s", method, path, wait)
        time.sleep(wait)
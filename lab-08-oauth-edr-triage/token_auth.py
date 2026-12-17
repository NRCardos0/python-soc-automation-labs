import time
import requests
from requests.auth import AuthBase

class TokenError(Exception):
    pass

class TokenAuth(AuthBase):
    def __init__(self, token_url, client_id, client_secret, scope, margin=4, timeout=10):
        self.token_url = token_url
        self.client_id = client_id
        #Stays inside the object, never printed
        self.client_secret = client_secret
        self.scope = scope
        self.margin = margin
        self.timeout = timeout
        self.access_token = None
        self.expires_at = 0.0

    def token(self):
        #Ask for a new one only if we have none or it is about to expire
        if self.access_token is None or time.monotonic() >= self.expires_at - self.margin:
            r = requests.post(self.token_url,
                              data={"grant_type": "client_credentials", "scope": self.scope},
                              auth=(self.client_id, self.client_secret),
                              timeout=self.timeout)
            if r.status_code != 200:
                try:
                    body = r.json()
                except ValueError:
                    body = {}
                raise TokenError(f"{r.status_code} {body.get('error')}: {body.get('error_description')}")
            body = r.json()
            self.access_token = body["access_token"]
            self.expires_at = time.monotonic() + body["expires_in"]
        return self.access_token

    def __call__(self, r):
        r.headers["Authorization"] = f"Bearer {self.token()}"
        r.register_hook("response", self.retry_once)
        return r

    #On a 401 invalid_token, get a new token and send the request again (only once)
    def retry_once(self, resp, **kwargs):
        www = resp.headers.get("WWW-Authenticate", "")
        if resp.status_code != 401 or "invalid_token" not in www:
            return resp
        if resp.request.headers.get("X-Retried"):
            #Already tried once, give up
            return resp
        #Drop the dead token
        self.access_token = None
        new_req = resp.request.copy()
        new_req.headers["Authorization"] = f"Bearer {self.token()}"
        new_req.headers["X-Retried"] = "1"
        new_resp = resp.connection.send(new_req, **kwargs)
        new_resp.history.append(resp)
        return new_resp

    #Revoke the current token when we are done
    def close(self):
        if self.access_token:
            revoke_url = self.token_url.replace("/oauth2/token", "/oauth2/revoke")
            requests.post(revoke_url, data={"token": self.access_token}, timeout=self.timeout)
            self.access_token = None

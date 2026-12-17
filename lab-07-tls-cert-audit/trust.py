import ssl
import requests

# Part A: bastion-fw, trust the lab CA
s = requests.Session()
s.verify = "pki/lab-ca.pem"
r = s.get("https://localhost:8441/", timeout=5)
print("bastion-fw      ", r.status_code)

# Part B: pki-portal, missing intermediate -> use bundle.pem
r = s.get("https://localhost:8448/", verify="bundle.pem", timeout=5)
print("pki-portal      ", r.status_code)


# Part C: siem-collector, self-signed -> trust its own cert
pem = ssl.get_server_certificate(("localhost", 8443))
with open("siem.pem", "w") as f:
    f.write(pem)
r = s.get("https://localhost:8443/", verify="siem.pem", timeout=5)
print("siem-collector  ", r.status_code)

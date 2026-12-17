# python-soc-automation-labs

These are the lab exercises I did in the scripting unit of my cybersecurity course at ATEC. Each one is a small Python script that talks to a security API and automates a simple SOC task.

The labs ran against local mock servers given in class. Those servers and the exercise sheets are not included, so the output files here come from my own runs.

## Labs

| Folder | What it does |
|---|---|
| `lab-04-ip-enrichment` | Looks up a list of IPs on a geolocation API, skipping private and invalid ones |
| `lab-05-resilient-enrichment` | Same idea with timeouts and error handling, plus a fixed version of a broken script |
| `lab-06-basic-auth-sessions` | Basic auth, sessions and cookies, log search and a simple brute force hunt |
| `lab-07-tls-cert-audit` | Checks the TLS certificates of a list of devices |
| `lab-08-oauth-edr-triage` | Gets OAuth tokens and sorts EDR detections by severity |
| `lab-09-retry-async-jobs` | Retries busy requests and waits for scan jobs to finish |

## How to use

Each folder has its own `requirements.txt`. Passwords go in a `.env` file, copied from `.env.example`.

```bash
cd lab-06-basic-auth-sessions
pip install -r requirements.txt
cp .env.example .env
python bruteforce_hunt.py
```

## Example

Output of `bruteforce_hunt.py`:

```
[+] 200 failures from 28 source IPs; 3 at or above 20
    203.0.113.45     60 failures  30 users
    198.51.100.23    48 failures   2 users  <-- SUCCESS AFTER FAILURES
    192.0.2.77       22 failures   2 users
[+] Wrote bruteforce_report.csv
```

All IPs, users and hosts in these files are lab data.

## Author

Nuno Cardoso

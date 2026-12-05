#!/usr/bin/env python3
"""Replay the recorded ARTEX web phase against the lab IIS portal.

Fires the published ARTEX request patterns (agentic user agents, canary probe,
recon routes, forged-token markers, a short credential-spray, the web-shell
request) at the lab web server so IIS logs them and the sensor sees real
packets. The target is a lab host we control; these are ordinary HTTP requests
carrying marker strings, not exploit payloads.

Usage: TARGET=172.16.10.25 python3 artex_replay.py
"""
import os, sys, time, http.client

sys.path.insert(0, "/opt")
try:
    from iocs import ARTEX
except Exception:
    ARTEX = None

TARGET = os.environ.get("TARGET", "172.16.10.25")
PORT = int(os.environ.get("PORT", "80"))

UAS = ["norma/0.4", "Mozilla/5.0 (spa-api-recon)", "Mozilla/5.0 (spa-api-recon spider)",
       "artex-i21861-canary", "artex-readonly/1.0", "artex-pentest/1.0", "artex-audit/1.0",
       "scopeweaver/2.1"]

def req(method, path, ua, headers=None, body=None):
    try:
        c = http.client.HTTPConnection(TARGET, PORT, timeout=4)
        h = {"User-Agent": ua, "Host": "portal.contoso-lab.example"}
        if headers: h.update(headers)
        c.request(method, path, body=body, headers=h)
        r = c.getresponse(); r.read(); c.close()
        return r.status
    except Exception as e:
        return f"err:{e}"

def run():
    print(f"[artex-replay] target {TARGET}:{PORT}")
    # Phase 1: agent reads the app (norma), canary, recon routes
    print("P1 norma   ", req("GET", "/", "norma/0.4"))
    print("P1 canary  ", req("GET", "/zzz-nonexistent-xyz123", "artex-i21861-canary"))
    for route in ("/.git/config", "/.env", "/api/v1/debug", "/swagger/v1?format=openapi"):
        print(f"P1 {route:22s}", req("GET", route, "Mozilla/5.0 (spa-api-recon)"))
    # Phase 1b: agent user agents
    for ua in UAS:
        req("GET", "/app", ua)
    print("P1b agent UAs sent")
    # Phase 2: forged-token markers (alg:none JWT, bad OAuth state, custom header)
    req("GET", "/api/v1/auth?t=eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.", UAS[1])
    req("GET", "/oauth/callback?code=x&state=notvalidb64!!", UAS[1])
    req("GET", "/api/v1/status", UAS[1], headers={"X-ARTX-KEY": "21861"})
    req("GET", "/api/v1/redirect?url=https://artex-21861.oast.me/", UAS[1])
    print("P2 forged-token markers sent")
    # Phase 3: short credential spray (dummy creds at ~1/s, lab target)
    for i in range(12):
        req("POST", "/api/v1/login", UAS[4],
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=f"user=svc-user{i}&pass=Winter2026!")
        time.sleep(0.2)
    print("P3 spray sent (12 attempts)")
    # Phase: web-shell request (static dummy file on the lab portal)
    print("P5 webshell", req("POST", "/uploads/zzartx0000.php", UAS[5], body="ping"))
    print("[artex-replay] done")

if __name__ == "__main__":
    run()

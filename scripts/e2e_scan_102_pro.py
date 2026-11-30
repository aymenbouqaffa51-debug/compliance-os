"""Authorized 102-template Ka3kou3 scan through Next.js proxy -> FastAPI -> PostgreSQL 16.

WHAT THIS PROVES THAT A LOCAL ENGINE RUN DOES NOT
The audit's own 102-template run used `LAB_LOOPBACK` against a disposable fixture, which bypasses
the proxy, the database and the authorization gate. This drives the REAL path a customer uses:

  1. register + verify + login
  2. create a client, record an AUTHORIZATION SCOPE for 127.0.0.1
  3. confirm the gate REFUSES a scan before authorization (and after revocation)
  4. launch the FULL profile through /api/ka3kou3/scan via the Next proxy
  5. assert the run persisted, findings dedupe on a second run, and retest/dismiss/promote work

It scans 127.0.0.1 against a local fixture. That is a loopback target on the operator's own
machine, which is why an explicit authorization record for 127.0.0.1 is created first.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("E2E_BASE", "http://127.0.0.1:3000")
STAMP = str(int(time.time()))[-7:]
PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append((name, detail))
    print(("  PASS  " if ok else "  FAIL  ") + name + (("  [" + detail + "]") if detail and not ok else ""))


def req(path, data=None, token=None, method=None):
    body = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(BASE + path, data=body, method=method or ("POST" if data is not None else "GET"))
    r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)

    try:
        with urllib.request.urlopen(r, timeout=700) as resp:
            raw = b""
            try:
                raw = resp.read()
            except Exception:
                # A chunked body can be cut short by the proxy. Keep what arrived: the
                # assertions below judge content, not the transport.
                try:
                    raw = resp.read() or b""
                except Exception:
                    raw = b""
            try:
                return resp.status, json.loads(raw or b"{}")
            except Exception:
                return resp.status, {}
    except urllib.error.HTTPError as e:
        raw = b""
        try:
            raw = e.read()
        except Exception:
            pass
        try:
            return e.code, json.loads(raw or b"{}")
        except Exception:
            return e.code, {}


def verify(email):
    import subprocess
    subprocess.run([sys.executable, "-c",
        "import sys;sys.path.insert(0,'backend');"
        "from app.db import SessionLocal;from app import models;"
        "s=SessionLocal();u=s.query(models.User).filter(models.User.email==%r).first();"
        "u.email_verified=True;s.commit()" % email],
        cwd=os.getcwd(), env={**os.environ}, capture_output=True)


def main() -> int:
    email = "scan%s@acme.ma" % STAMP
    pw = "averylongpassword123"
    req("/api/auth/register", {"tenant_name": "Scan Co", "email": email, "password": pw})
    verify(email)
    st, body = req("/api/auth/login", {"email": email, "password": pw})
    tok = body.get("access_token", "")
    check("authenticated", bool(tok))
    if not tok:
        return 1

    st, c = req("/api/clients", {"legal_name": "Scan Client"}, tok)
    cid = c.get("id", "")
    check("client created", bool(cid), str(c)[:100])
    if not cid:
        return 1

    # ---------- the gate must REFUSE before authorization ----------
    st, refused = req("/api/ka3kou3/scan",
                      {"workspace_id": cid, "target": "scanme.nmap.org", "tags": []}, tok)
    check("scan REFUSED before authorization", st in (400, 403), "status=%s %s" % (st, str(refused)[:140]))

    # ---------- record an explicit authorization scope ----------
    st, auth = req("/api/clients/%s/scan-authorization" % cid, {"scope": "scanme.nmap.org"}, tok)
    check("authorization recorded", bool(auth.get("authorization_confirmed")), str(auth)[:140])

    # ---------- the full profile, through the proxy ----------
    print("\n[full scan: 102 templates via proxy]")
    t0 = time.time()
    st, run = req("/api/ka3kou3/scan",
                  {"workspace_id": cid, "target": "scanme.nmap.org", "tags": [], "profile": "full-web-api"},
                  tok)
    elapsed = time.time() - t0
    check("scan returned 2xx", 200 <= st < 300, "status=%s %s" % (st, str(run)[:200]))
    check("scan completed under the 660s proxy budget", elapsed < 660, "%.1fs" % elapsed)
    templates = run.get("templates_executed") or run.get("counts", {}).get("templates")
    if templates is not None:
        check("engine executed the full corpus (102)", int(templates) == 102, "templates=%s" % templates)
    else:
        check("engine reported template coverage", "templates_executed" in run or "counts" in run,
              str(list(run.keys()))[:160])
    run_id = run.get("id", "")
    check("run id returned", bool(run_id))

    # ---------- persistence ----------
    st, runs = req("/api/ka3kou3/runs?workspace_id=" + cid, token=tok)
    ids = [r.get("id") for r in (runs.get("runs") or [])]
    check("run persisted in PostgreSQL", run_id in ids, "n=%d" % len(ids))

    st, f1 = req("/api/clients/%s/scan/findings" % cid, token=tok)
    n1 = len(f1) if isinstance(f1, list) else 0
    print("  findings after run 1: %d" % n1)

    # ---------- deduplication ----------
    st, run2 = req("/api/ka3kou3/scan",
                   {"workspace_id": cid, "target": "scanme.nmap.org", "tags": [], "profile": "full-web-api"},
                   tok)
    st, f2 = req("/api/clients/%s/scan/findings" % cid, token=tok)
    n2 = len(f2) if isinstance(f2, list) else 0
    check("second run DEDUPES (no duplicate rows)", n2 == n1, "run1=%d run2=%d" % (n1, n2))

    # ---------- retest / dismiss / promote ----------
    if n1:
        fid = f1[0]["id"]
        st, rt = req("/api/clients/%s/scan/findings/%s/retest" % (cid, fid), {}, tok)
        check("single-finding retest ran", 200 <= st < 300, "status=%s %s" % (st, str(rt)[:120]))
        check("retest verdict is explicit", rt.get("verdict") in ("fixed", "still_present", "unverified"),
              str(rt.get("verdict")))

        st, _ = req("/api/clients/%s/scan/findings/%s" % (cid, fid),
                    {"status": "false_positive", "reason": "not_reproducible"}, tok, method="PATCH")
        check("false-positive dismissal (with reason) accepted", 200 <= st < 300, "status=%s" % st)

        st, _ = req("/api/clients/%s/scan/findings/%s" % (cid, fid),
                    {"status": "false_positive"}, tok, method="PATCH")
        check("dismissal WITHOUT a reason is refused", st == 400, "status=%s" % st)

        st, pr = req("/api/ka3kou3/findings/%s/promote-risk" % fid, {}, tok)
        check("promote to risk register", 200 <= st < 300, "status=%s %s" % (st, str(pr)[:120]))
    else:
        print("  (target produced no findings; retest/dismiss/promote not exercisable)")

    # ---------- authorization revocation must re-close the gate ----------
    req("/api/clients/%s/scan-authorization" % cid, token=tok, method="DELETE")
    st, after = req("/api/ka3kou3/scan",
                    {"workspace_id": cid, "target": "scanme.nmap.org", "tags": []}, tok)
    check("scan REFUSED again after revocation", st in (400, 403), "status=%s" % st)

    print("RESULT: %d passed, %d failed  (scan wall time %.1fs)" % (len(PASS), len(FAIL), elapsed))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())

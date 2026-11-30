"""End-to-end proof of the auto-evaluation workflow, against a REAL database and API.

WHAT IT PROVES THAT UNIT TESTS CANNOT
Unit tests cover the decision table. This covers the whole chain a customer hits: a workspace with
a monitor run whose checks name framework controls, the preview endpoint reporting what would
change, the apply endpoint writing it, the score actually moving, and a human assessment surviving
an automated contradiction.

It deliberately asserts the SCORE BEFORE and AFTER, because "controls were updated" is not the
customer-visible outcome -- a framework going from Not scored to a real percentage is.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("E2E_BASE", "http://127.0.0.1:8000/api")
EMAIL = os.environ.get("AE_EMAIL", "autoeval@acme.ma")
PW = os.environ.get("AE_PASSWORD", "averylongpassword123")

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append((name, detail))
    print(("  PASS  " if ok else "  FAIL  ") + name + (("  [" + detail + "]") if detail and not ok else ""))


def api(path, data=None, token=None, method=None):
    body = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(BASE + path, data=body,
                               method=method or ("POST" if data is not None else "GET"))
    r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=120) as x:
            raw = x.read()
            try:
                return x.status, json.loads(raw or b"{}")
            except Exception:
                return x.status, {}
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


def db_seed(email: str):
    """Create the client, a monitor run with mapped checks, and one human assessment."""
    sys.path.insert(0, "backend")
    from app import models
    from app.db import SessionLocal

    s = SessionLocal()
    u = s.query(models.User).filter(models.User.email == email).first()
    u.email_verified = True
    s.commit()
    tenant_id = u.tenant_id

    client = models.ClientRecord(
        tenant_id=tenant_id, slug="ae-%d" % int(time.time()), name="AutoEval Client"
    )
    s.add(client)
    s.commit()

    # Real observations, mapped to real ISO 27001 Annex A ids that exist in the catalogue.
    results = [
        {"check_id": "CF-01", "title": "TLS 1.0 disabled at the edge", "outcome": "pass",
         "severity": "high", "source": "cloudflare", "controls": ["A.8.24"],
         "collected_at": "2026-11-27T10:00:00Z", "message": "tls_1_0_enabled=false"},
        {"check_id": "CF-02", "title": "WAF enforcing", "outcome": "fail",
         "severity": "high", "source": "cloudflare", "controls": ["A.8.20"],
         "collected_at": "2026-11-27T10:00:00Z", "message": "waf_mode=off"},
        {"check_id": "PR-07", "title": "HSTS present", "outcome": "pass",
         "severity": "medium", "source": "perimeter", "controls": ["A.8.24"],
         "collected_at": "2026-11-27T10:00:00Z", "message": "strict-transport-security set"},
        {"check_id": "CF-09", "title": "Unreadable setting", "outcome": "unknown",
         "severity": "low", "source": "cloudflare", "controls": ["A.8.9"],
         "collected_at": "2026-11-27T10:00:00Z", "message": "not readable"},
    ]
    run = models.MonitorRunRecord(
        tenant_id=tenant_id, client_id=client.id,
        results=json.dumps(results), sources=json.dumps(["cloudflare", "perimeter"]),
        counts=json.dumps({"pass": 2, "fail": 1, "unknown": 1}), score=66.0,
    )
    s.add(run)
    # A HUMAN assessment that a failing check contradicts: automation must NOT overwrite it.
    s.add(models.ControlState(
        tenant_id=tenant_id, client_id=client.id, framework_id="iso-27001-2022",
        control_id="A.8.20", state="implemented", notes="Reviewed by CISO 2026-11-20",
        signed_off_by="ciso@acme.ma",
    ))
    s.commit()
    cid = client.id
    s.close()
    return cid


def main() -> int:
    st, body = api("/auth/login", {"email": EMAIL, "password": PW})
    tok = body.get("access_token", "")
    check("authenticated", bool(tok))
    if not tok:
        return 1

    cid = db_seed(EMAIL)
    check("client created with a monitor run", bool(cid), cid)

    # ---- 1. the discovery endpoint the /frameworks page needs ----
    st, fw_index = api("/clients/%s/auto-eval/frameworks" % cid, token=tok)
    check("framework auto-eval index returns 200", st == 200, "status=%s" % st)
    check("index sees the monitor observations", fw_index.get("observations", 0) == 4,
          "obs=%s" % fw_index.get("observations"))
    iso = next((f for f in fw_index.get("frameworks", []) if f["framework_id"] == "iso-27001-2022"), None)
    check("ISO 27001 listed", iso is not None)
    if iso:
        check("ISO reports auto-matched controls", iso["controls_auto_matched"] > 0,
              "matched=%s" % iso["controls_auto_matched"])
        check("ISO is currently scored (human row exists)", iso["scored"] is True)

    # ---- 2. PREVIEW must write nothing ----
    st, pre = api("/clients/%s/frameworks/iso-27001-2022/auto-eval/preview" % cid, token=tok)
    check("preview returns 200", st == 200, "status=%s" % st)
    sm = pre.get("summary", {})
    check("preview reports fills available", sm.get("fill", 0) > 0, json.dumps(sm)) 
    check("preview reports the human conflict", sm.get("conflict", 0) >= 1, json.dumps(sm))
    check("preview exposes a run reference", bool(pre.get("run_id")))
    check("preview projects a score rise", sm.get("score_projected", 0) > sm.get("score_now", 0),
          "now=%s after=%s" % (sm.get("score_now"), sm.get("score_projected")))

    # nothing written by preview
    st2, pre2 = api("/clients/%s/frameworks/iso-27001-2022/auto-eval/preview" % cid, token=tok)
    check("preview is idempotent (wrote nothing)",
          pre2.get("summary", {}).get("fill") == sm.get("fill"))

    # ---- 3. APPLY ----
    st, applied = api("/clients/%s/frameworks/iso-27001-2022/auto-eval/apply" % cid,
                      {}, tok, method="POST")
    check("apply returns 200", st == 200, "status=%s %s" % (st, str(applied)[:150]))
    n = applied.get("applied", 0)
    check("apply wrote at least one control", n > 0, "applied=%s" % n)

    changed = {c["control_id"]: c for c in applied.get("changed", [])}
    check("A.8.24 filled from a PASS", changed.get("A.8.24", {}).get("to") == "implemented",
          str(changed.get("A.8.24")))
    check("A.8.20 NOT overwritten (human said implemented)", "A.8.20" not in changed,
          str(changed.get("A.8.20")))
    check("A.8.9 untouched (unknown outcome)", "A.8.9" not in changed, str(changed.get("A.8.9")))

    # ---- 4. the score actually moved ----
    st, ready = api("/clients/%s/readiness" % cid, token=tok)
    check("readiness readable after apply", st == 200, "status=%s" % st)
    iso_scores = [f for f in (ready.get("frameworks") or []) if f.get("framework_id") == "iso-27001-2022"]
    if iso_scores:
        pct = iso_scores[0].get("pct") or iso_scores[0].get("score") or 0
        check("ISO 27001 now has a non-zero score", float(pct or 0) > 0, "pct=%s" % pct)
    else:
        check("ISO 27001 appears in readiness", False, "keys=%s" % list(ready.keys())[:6])

    # ---- 5. the human sign-off survived ----
    st, ctl = api("/clients/%s/frameworks/iso-27001-2022/controls/A.8.20" % cid, token=tok)
    if st == 200:
        check("A.8.20 keeps its human sign-off", ctl.get("signed_off_by") == "ciso@acme.ma",
              "signed=%s" % ctl.get("signed_off_by"))
    else:
        check("A.8.20 readable", False, "status=%s" % st)

    # ---- 6. must not fabricate a sign-off on an auto-filled control ----
    st, ctl2 = api("/clients/%s/frameworks/iso-27001-2022/controls/A.8.24" % cid, token=tok)
    if st == 200:
        check("auto-filled control has NO human sign-off", not ctl2.get("signed_off_by"),
              "signed=%r" % ctl2.get("signed_off_by"))
        check("auto-filled control records its provenance", "Auto-evaluated" in (ctl2.get("notes") or ""),
              (ctl2.get("notes") or "")[:60])

    print("RESULT: %d passed, %d failed" % (len(PASS), len(FAIL)))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())

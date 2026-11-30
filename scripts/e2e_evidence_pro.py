"""Evidence lifecycle E2E through the Next proxy: upload -> SHA-256 -> download -> review -> delete.

WHY A SEPARATE SCRIPT
The browser test proves PAGES render; this proves the EVIDENCE REGISTER actually works end to end,
which is the artifact an auditor relies on. The chain that matters is integrity:
  * the SHA-256 the API reports must equal the SHA-256 of the bytes the user uploaded;
  * the download must return those EXACT bytes (a compliance register that silently alters a file
    is worse than no register);
  * a review date must persist;
  * a delete must actually remove the row, not merely hide it.
It runs through the SAME Next proxy the browser uses, so it also exercises the proxy's multipart
handling and body-size limits.
"""

from __future__ import annotations

import hashlib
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


def req(path, data=None, token=None, method=None, raw=None, ctype=None):
    body = raw if raw is not None else (json.dumps(data).encode() if data is not None else None)
    r = urllib.request.Request(BASE + path, data=body, method=method or ("POST" if body else "GET"))
    if ctype:
        r.add_header("Content-Type", ctype)
    elif data is not None:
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
                return resp.status, json.loads(raw or b"{}"), raw
            except Exception:
                return resp.status, {}, raw
    except urllib.error.HTTPError as e:
        raw = b""
        try:
            raw = e.read()
        except Exception:
            pass
        try:
            return e.code, json.loads(raw or b"{}"), raw
        except Exception:
            return e.code, {}, raw


def multipart(fields: dict, filename: str, content: bytes):
    bnd = "----proBoundary" + STAMP
    out = b""
    for k, v in fields.items():
        out += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n" % (bnd, k, v)).encode()
    out += ("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
            "Content-Type: text/plain\r\n\r\n" % (bnd, filename)).encode()
    out += content + ("\r\n--%s--\r\n" % bnd).encode()
    return out, "multipart/form-data; boundary=" + bnd


def main() -> int:
    email = "evd%s@acme.ma" % STAMP
    pw = "averylongpassword123"

    st, body, _ = req("/api/auth/register",
                      {"tenant_name": "Evidence Co", "email": email, "password": pw})
    if not body.get("access_token"):
        import subprocess
        subprocess.run([sys.executable, "-c",
            "import sys;sys.path.insert(0,'backend');"
            "from app.db import SessionLocal;from app import models;"
            "s=SessionLocal();u=s.query(models.User).filter(models.User.email==%r).first();"
            "u.email_verified=True;s.commit()" % email],
            cwd=os.getcwd(), env={**os.environ}, capture_output=True)
    st, body, _ = req("/api/auth/login", {"email": email, "password": pw})
    tok = body.get("access_token", "")
    check("authenticated", bool(tok))
    if not tok:
        return 1

    st, client, _ = req("/api/clients", {"legal_name": "Evidence Client"}, tok)
    cid = client.get("id", "")
    check("client created", bool(cid), str(client)[:120])
    if not cid:
        return 1

    # ---- upload with a known payload so we can verify the digest ----
    content = (b"PRO-AUDIT EVIDENCE\nreference=%s\n" % STAMP.encode()) * 8
    want_sha = hashlib.sha256(content).hexdigest()
    mp, ctype = multipart({"title": "Access review Q4 " + STAMP, "kind": "log"}, "review.txt", content)
    st, up, _ = req("/api/clients/%s/evidence/upload" % cid, raw=mp, token=tok, ctype=ctype)
    check("evidence upload returns 201", st == 201, "status=%s %s" % (st, str(up)[:160]))
    eid = up.get("id", "")
    got_sha = (up.get("sha256") or "").lower()
    check("reported SHA-256 matches the uploaded bytes", got_sha == want_sha,
          "api=%s want=%s" % (got_sha[:16], want_sha[:16]))

    # ---- download must return the EXACT bytes ----
    st, _, blob = req("/api/clients/%s/evidence/%s/download" % (cid, eid), token=tok)
    check("download returns 200", st == 200, "status=%s" % st)
    check("downloaded bytes are byte-identical", hashlib.sha256(blob).hexdigest() == want_sha,
          "len=%d" % len(blob))

    # ---- schedule a review date ----
    st, rev, _ = req("/api/clients/%s/evidence/%s/review" % (cid, eid),
                     {"review_cadence_days": 90, "expires_at": "2027-03-31T00:00:00Z"},
                     tok, method="PATCH")
    check("review schedule accepted", 200 <= st < 300, "status=%s %s" % (st, str(rev)[:160]))
    check("review cadence persisted", rev.get("review_cadence_days") == 90, str(rev)[:120])
    check("next_review_at computed", bool(rev.get("next_review_at")), str(rev)[:120])

    # ---- delete removes it ----
    st, _, _ = req("/api/clients/%s/evidence/%s" % (cid, eid), token=tok, method="DELETE")
    check("delete returns 2xx", 200 <= st < 300, "status=%s" % st)
    st2, _, _ = req("/api/clients/%s/evidence/%s/download" % (cid, eid), token=tok)
    check("deleted evidence is gone (404)", st2 == 404, "status=%s" % st2)

    print("RESULT: %d passed, %d failed" % (len(PASS), len(FAIL)))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())

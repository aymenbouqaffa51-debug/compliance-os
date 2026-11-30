#!/usr/bin/env python3
"""Add ASVS / CNDP technical-security mappings to the perimeter checks (WS1.1 expansion).

Only mappings where the check DIRECTLY PROVES the control are added -- a perimeter probe can
prove HSTS is set, so ASVS-3.4.1 is legitimate; it cannot prove MFA, so ASVS-6.3.3 is not
claimed from here. That distinction is what keeps automated claims auditable.

Mappings added:
  PER-03/PER-04 HSTS          -> ASVS-3.4.1  (HSTS enforced including subdomains)
  PER-05 CSP                  -> ASVS-3.4.3  (CSP restricts executable content)
  PER-01/PER-03 TLS+headers   -> MA09-08-06  (CNDP technical security measures)
  PER-05..PER-07 headers      -> MA09-08-06  (CNDP technical security measures)
  PER-02 cert validity        -> MA09-08-06
"""
from __future__ import annotations

import pathlib

import yaml

PATH = pathlib.Path(
    "/workspace/tasks/a58c0b1d-d12f-438e-b7d9-0edfb10ce155/v1601/compliance_os/data/checks/perimeter.yaml"
)

CNDP = "MA09-08-06"  # Mesures de securite du responsable et du sous-traitant
HSTS = "ASVS-3.4.1"  # HSTS enforced including subdomains
CSP = "ASVS-3.4.3"   # Content-Security-Policy restricts executable content

PLAN = {
    "PER-01": [CNDP],
    "PER-02": [CNDP],
    "PER-03": [HSTS, CNDP],
    "PER-04": [HSTS],
    "PER-05": [CSP, CNDP],
    "PER-06": [CNDP],
    "PER-07": [CNDP],
}
FRAMEWORK_OWNER = {HSTS: "owasp-asvs-5.0", CSP: "owasp-asvs-5.0", CNDP: "loi-09-08"}

doc = yaml.safe_load(PATH.read_text()) or {}
added = 0
for check in doc.get("checks") or []:
    cid = str(check.get("id"))
    for ref in PLAN.get(cid, []):
        maps = check.setdefault("maps_to", [])
        if ref not in maps:
            maps.append(ref)
            added += 1
        owner = FRAMEWORK_OWNER[ref]
        fws = check.setdefault("frameworks", [])
        if owner not in fws:
            fws.append(owner)
        check["frameworks"] = sorted(set(fws))

header = []
for line in PATH.read_text().splitlines(keepends=True):
    if line.startswith("#") or not line.strip():
        header.append(line)
    else:
        break
body = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, default_flow_style=False, width=100)
PATH.write_text("".join(header) + body)
print("mappings added:", added)

"""Sovereignty & platform trust posture (WS6).

WHY THIS EXISTS
---------------
A Moroccan bank or a government buyer cannot accept "we are secure" as a sentence. Their
procurement file needs verifiable answers to five questions:

1. Is tenant data actually isolated at the database layer? (RLS policies, counted live.)
2. Can the audit trail be shown to be unaltered? (HMAC hash-chain verification.)
3. Where does the data live, and is that inside the required jurisdiction?
4. Are the platform's own controls on? (MFA enforcement, malware gate, phishing-resistant auth.)
5. Can we hand over the statutory paperwork? (CNDP declaration, DPA.)

Every answer is computed from live state, never hardcoded. A value that cannot be read is
reported as `None` with a reason -- an unverifiable claim is worse than a missing one in a
procurement review.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

#: Template documents a procurement file needs, relative to compliance_os/data/templates.
TEMPLATES = (
    ("cndp_declaration", "pack-declarez-moi-fr.md",
     "CNDP declaration pack (Loi 09-08)"),
    ("dpa", "dpa-fr.md", "Data processing agreement (article 23)"),
)


def _env_flag(name: str) -> Optional[bool]:
    """True/False when the flag is set, None when it is unset (unset != off)."""
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return None
    return raw.strip().lower() in ("1", "true", "yes", "on")


def rls_coverage(db: Any, models: Any) -> Dict[str, Any]:
    """Count RLS policies the database actually has.

    Reads `pg_policies` on PostgreSQL; on SQLite the answer is genuinely unknown (there is no
    RLS), so it reports `supported: False` instead of pretending to be zero-or-all.
    """
    from sqlalchemy import text as _text

    dialect = getattr(getattr(db, "bind", None), "dialect", None)
    name = getattr(dialect, "name", "") or ""
    if name != "postgresql":
        return {
            "supported": False,
            "dialect": name or "unknown",
            "policies": None,
            "tables": None,
            "reason": "row level security is a PostgreSQL feature; this deployment is %s"
                      % (name or "unknown"),
        }
    try:
        policies = db.execute(_text(
            "SELECT count(*) FROM pg_policies WHERE schemaname = current_schema()"
        )).scalar()
        tables = db.execute(_text(
            "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()"
        )).scalar()
        return {
            "supported": True,
            "dialect": name,
            "policies": int(policies or 0),
            "tables": int(tables or 0),
            "reason": "",
        }
    except Exception as exc:  # noqa: BLE001 - a posture read never 500s
        return {"supported": True, "dialect": name, "policies": None, "tables": None,
                "reason": "could not read pg_policies: %s" % type(exc).__name__}


def build_sovereignty_posture(
    *, db: Any = None, models: Any = None, tenant_id: str = "",
    audit_chain: Optional[Dict[str, Any]] = None,
    templates_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble the live trust packet."""
    import pathlib

    payload: Dict[str, Any] = {}

    payload["postgres_rls"] = rls_coverage(db, models) if db is not None else {
        "supported": False, "dialect": "unknown", "policies": None, "tables": None,
        "reason": "no database session",
    }

    if audit_chain is None:
        payload["audit_chain"] = {"ok": None, "records": 0, "reason": "not verified"}
    else:
        payload["audit_chain"] = {
            "ok": bool(audit_chain.get("ok")),
            "records": int(audit_chain.get("records") or 0),
            "broken_at": audit_chain.get("broken_at"),
            "continuity": "intact" if audit_chain.get("ok") else "broken",
        }

    region = (os.environ.get("COMPLIANCE_REGION") or "").strip()
    required = (os.environ.get("COMPLIANCE_REGION_REQUIRED") or "").strip()
    payload["data_residency"] = {
        "hosting_region": region or None,
        "required_region": required or None,
        # Only a real comparison can answer this. Missing config is UNKNOWN, not compliant.
        "compliant": (region == required) if (region and required) else None,
        "reason": ("" if (region and required)
                   else "set COMPLIANCE_REGION and COMPLIANCE_REGION_REQUIRED to verify"),
    }

    payload["platform_controls"] = {
        # Unset is reported as None: "not configured" is not "disabled".
        "mfa_enforcement": _env_flag("MFA_ENFORCEMENT_REQUIRED"),
        "webauthn_available": _env_flag("WEBAUTHN_ENABLED"),
        "clamav_malware_gate": _env_flag("CLAMAV_ENABLED"),
        "encryption_at_rest": _env_flag("ENCRYPTION_AT_REST_ENABLED"),
    }

    base = templates_dir or "compliance_os/data/templates"
    root = pathlib.Path(base)
    docs: List[Dict[str, Any]] = []
    for key, filename, label in TEMPLATES:
        path = root / filename
        docs.append({
            "key": key,
            "label": label,
            "filename": filename,
            "available": path.is_file(),
            "bytes": path.stat().st_size if path.is_file() else 0,
        })
    payload["procurement_documents"] = docs

    # A single honest headline.
    #
    # Every dimension is counted, and UNKNOWN counts as NOT verified. An earlier version
    # emitted only the dimensions it could already answer, so a SQLite deployment with no
    # region configured reported "2/2 verified, all green" -- precisely the flattering claim
    # a procurement reviewer is trying to avoid. `unknown` is now a first-class outcome.
    dimensions = []
    rls = payload["postgres_rls"]
    dimensions.append(("postgres_rls",
                       None if not rls["supported"] else bool(rls.get("policies"))))
    chain = payload["audit_chain"]
    dimensions.append(("audit_chain", chain.get("ok")))
    dimensions.append(("data_residency", payload["data_residency"]["compliant"]))
    dimensions.append(("procurement_documents", all(d["available"] for d in docs)))

    payload["verification_detail"] = [
        {"check": name,
         "status": ("verified" if value is True
                    else "failed" if value is False else "unknown"),
         "verified": value}
        for name, value in dimensions
    ]
    verified = [v for _n, v in dimensions if v is True]
    unknown = [n for n, v in dimensions if v is None]
    failed = [n for n, v in dimensions if v is False]
    payload["verified_checks"] = len(verified)
    payload["total_checks"] = len(dimensions)
    payload["unknown_checks"] = unknown
    payload["failed_checks"] = failed
    # Green only when EVERY dimension verified. Unknown is not green.
    payload["all_verified"] = (not unknown and not failed)
    return payload

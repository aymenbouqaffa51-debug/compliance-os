"""WS1.2: bind the claim builders to the client's real framework scope + crossmap cadence.

Before: every builder resolved against the module constant `_PRIMARY_FRAMEWORKS = ("iso-27001-2022",)`,
so a workspace that selected loi-05-20 / soc2 / ASVS had its automated claims filtered down to ISO
alone. The score existed, but it was not the score the customer asked for.

After: each builder receives the workspace's active scope from `resolve_target_frameworks()`, which
already implements the documented precedence (workspace selection -> tenant onboarding -> history ->
ISO baseline). `_exact_targets` still requires an exact id inside that scope, so a mapping only
counts when the framework actually ships that control.

Also wires `compliance_os.crossmap.freshness_state`: a monitor PASS whose collection age exceeds the
control's cadence is downgraded to direction="unknown", because evidence nobody refreshed is not
continuous compliance.
"""
from __future__ import annotations

import pathlib
import re

PATH = pathlib.Path("/workspace/tasks/a58c0b1d-d12f-438e-b7d9-0edfb10ce155/v1601/backend/app/reconcile_service.py")
src = PATH.read_text()

# ── 1. Import crossmap next to the other engine imports ────────────────────
old_import = "from compliance_os import checks as check_engine, registry, scoring"
assert old_import in src, "registry import not found"
if "from compliance_os import crossmap" not in src:
    src = src.replace(
        old_import,
        "from compliance_os import crossmap\nfrom compliance_os import registry",
        1,
    )

# ── 2. Add a scope resolver used by every builder ──────────────────────────
anchor = "def _claims_from_monitor(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:"
assert anchor in src
scope_helper = '''def _active_scope(db: Session, client) -> List[str]:
    """The workspace's active framework ids, for every claim builder.

    Resolved through the ONE documented precedence rule in `resolve_framework_scope`
    (workspace selection -> tenant onboarding -> assessment history -> ISO baseline), so a
    claim can never be evaluated against a different scope than the score it feeds.
    """
    try:
        existing = [
            row for row in db.execute(
                select(models.ControlState.framework_id).where(
                    models.ControlState.tenant_id == getattr(client, "tenant_id", ""),
                    models.ControlState.client_id == client.id,
                ).distinct()
            ).scalars().all()
            if row
        ]
    except Exception:  # noqa: BLE001 - a scope lookup must never break reconciliation
        existing = []
    try:
        scope = resolve_target_frameworks(client, db, existing)
    except Exception:  # noqa: BLE001
        scope = []
    return list(scope) or list(_PRIMARY_FRAMEWORKS)


def _stale_downgrade(direction: str, collected_at: str, cadence_days: int) -> str:
    """Downgrade a clear claim to `unknown` when its evidence is older than its cadence.

    A PASS collected 40 days ago against a 30-day cadence proves nothing today. Calling it
    "clear" is how a stale dashboard reads as continuous compliance; "unknown" is the honest
    answer and the UI already renders that state distinctly.
    """
    if direction != "clear":
        return direction
    try:
        state, _age = crossmap.freshness_state(collected_at, cadence_days)
    except Exception:  # noqa: BLE001
        return direction
    return "unknown" if state == "stale" else direction


''' + anchor
src = src.replace(anchor, scope_helper, 1)

# ── 3. Monitor claims: scope-aware + cadence staleness ─────────────────────
old = '''def _claims_from_monitor(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    """Use only the newest full cycle; stale PASS claims must not survive disconnects."""
    run = db.execute('''
new = '''def _claims_from_monitor(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    """Use only the newest full cycle; stale PASS claims must not survive disconnects."""
    scope = _active_scope(db, client)
    run = db.execute('''
assert old in src, "monitor head not found"
src = src.replace(old, new, 1)

old = '''        for framework_id, control_id in _targets_for_monitor_result(result):
            claims.append(R.EvidenceClaim(
                framework_id=framework_id,
                control_id=control_id,
                source="monitor",
                direction=("clear" if outcome == "PASS" else "open" if outcome == "FAIL" else "unknown"),
                severity=severity,'''
new = '''        direction = ("clear" if outcome == "PASS" else "open" if outcome == "FAIL" else "unknown")
        # A PASS older than the control's cadence is unknown, not clear.
        collected_at = str(result.get("collected_at") or result.get("observed_at")
                           or getattr(run, "started_at", "") or "")
        cadence = int(result.get("cadence_days") or crossmap.DEFAULT_CADENCE_DAYS)
        direction = _stale_downgrade(direction, str(collected_at), cadence)
        for framework_id, control_id in _targets_for_monitor_result(result, scope):
            claims.append(R.EvidenceClaim(
                framework_id=framework_id,
                control_id=control_id,
                source="monitor",
                direction=direction,
                severity=severity,'''
assert old in src, "monitor claim loop not found"
src = src.replace(old, new, 1)

# ── 4. _targets_for_monitor_result accepts an explicit scope ──────────────
old = '''def _targets_for_monitor_result(result: Dict[str, Any]) -> Set[Tuple[str, str]]:
    check_id = str(result.get("check_id") or "")
    frameworks = result.get("frameworks") or _check_frameworks(check_id)
    refs = set(result.get("controls") or []) | set(result.get("maps_to") or [])
    return _exact_targets(refs, [str(fid) for fid in frameworks])'''
new = '''def _targets_for_monitor_result(
    result: Dict[str, Any],
    scope: Optional[List[str]] = None,
) -> Set[Tuple[str, str]]:
    """Resolve a check result to (framework, control) targets.

    `scope` narrows to the workspace's active frameworks when supplied; without it the
    check's own declared frameworks are used, which is what the integrity test asserts.
    Intersecting the two is deliberate: a check may declare a framework the workspace has
    not selected, and scoring that control would inflate a denominator nobody asked for.
    """
    check_id = str(result.get("check_id") or "")
    declared = [str(fid) for fid in (result.get("frameworks") or _check_frameworks(check_id))]
    if scope:
        allowed = [fid for fid in declared if fid in set(scope)]
        # Fall back to the declared set when the two do not intersect at all, so a
        # workspace whose scope predates a check never loses evidence silently.
        declared = allowed or declared
    refs = set(result.get("controls") or []) | set(result.get("maps_to") or [])
    return _exact_targets(refs, declared)'''
assert old in src, "_targets_for_monitor_result not found"
src = src.replace(old, new, 1)

# ── 5. Every remaining _PRIMARY_FRAMEWORKS call site uses the real scope ──
for fn in ("_claims_from_active_checks", "_claims_from_cve",
           "_claims_from_offensive", "_claims_from_policies"):
    marker = "def %s(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:" % fn
    assert marker in src, marker
    # Insert the scope lookup as the first statement of the builder.
    src = src.replace(marker, marker + '\n    scope = _active_scope(db, client)', 1)

src = src.replace(
    "_exact_targets(mapped, list(_PRIMARY_FRAMEWORKS))",
    "_exact_targets(mapped, scope)",
)
src = src.replace(
    "_exact_targets(set(satisfied), list(_PRIMARY_FRAMEWORKS))",
    "_exact_targets(set(satisfied), scope)",
)

PATH.write_text(src)
print("scope-aware:", src.count("_exact_targets(mapped, scope)"), "call sites rewritten")
print("_PRIMARY_FRAMEWORKS remaining:", len(re.findall(r"_exact_targets\([^\n]*_PRIMARY_FRAMEWORKS", src)))

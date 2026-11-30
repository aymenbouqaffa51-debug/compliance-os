"""2h: Ka3kou3 engagement engine - safety, phases, profiles, masking, diff, retest, FP.

EACH TEST EXISTS BECAUSE THE FAILURE IT CATCHES IS SILENT
A scanner that runs one template too many, reports an empty scan as clean, leaks a credential
into a PoC, or closes a finding on a network error all look identical to success from the
outside. These assertions are the difference.
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import pytest  # noqa: E402

from compliance_os import ka3kou3 as k3  # noqa: E402
from compliance_os import ka3kou3_engine as E  # noqa: E402


@pytest.fixture(scope="module")
def corpus():
    templates, problems = k3.load_templates()
    assert problems == [], problems
    return templates


# ============================================================== safety: read_only
def test_every_shipped_template_declares_read_only(corpus):
    """All 102 templates must DECLARE read_only -- not merely default to it."""
    assert len(corpus) == 102, len(corpus)
    offenders = E.assert_read_only(corpus)
    assert offenders == [], (
        "templates that are not explicitly read_only would run intrusive requests: %s" % offenders
    )


def test_intrusive_template_is_detected_not_run(corpus):
    """A template declaring anything else must be caught and dropped."""

    class Fake:
        id = "intrusive-one"
        safety = "intrusive"

    assert E.assert_read_only([Fake()]) == ["intrusive-one"]
    assert E.filter_safe([Fake()] + list(corpus[:2])) == list(corpus[:2])


def test_engine_already_refuses_bodies_and_methods():
    """The foundation this module builds on: no POST/PUT, no request bodies."""
    from compliance_os import vuln_engine

    assert vuln_engine.ALLOWED_METHODS == {"GET", "HEAD"}
    for forbidden in ("payload", "body", "exec", "shell", "command"):
        assert forbidden in vuln_engine.FORBIDDEN_KEYS, forbidden


# ======================================================================== phases
def test_phases_are_in_the_required_order():
    assert E.PHASES == (
        "Scoping", "Reconnaissance", "Enumeration",
        "Vulnerability Assessment", "Validation", "Reporting",
    )


def test_phase_tracker_records_first_entry_and_refuses_to_go_back():
    t = E.PhaseTracker()
    assert t.current == ""
    t.advance("Scoping", at="2026-01-01T00:00:00Z")
    t.advance("Reconnaissance", at="2026-01-01T00:10:00Z")
    assert t.current == "Reconnaissance"

    # Re-entering keeps the FIRST timestamp: "when did we start" has one answer.
    t.advance("Reconnaissance", at="2026-01-01T09:00:00Z")
    assert t.entered["Reconnaissance"] == "2026-01-01T00:10:00Z"

    with pytest.raises(k3.Ka3kou3Error):
        t.advance("Scoping")


def test_skipped_phases_are_reported():
    """A quick recon starting at Assessment must be able to show what it never did."""
    t = E.PhaseTracker()
    t.advance("Vulnerability Assessment")
    assert "Scoping" in t.skipped()
    assert "Reconnaissance" in t.skipped()
    assert "Vulnerability Assessment" not in t.skipped()


def test_unknown_phase_is_refused():
    with pytest.raises(k3.Ka3kou3Error):
        E.PhaseTracker().advance("Hacking")


# ======================================================================= profiles
def test_four_profiles_exist():
    assert {p.id for p in E.PROFILES} == {
        "quick-recon", "full-web-api", "owasp-top10", "cve-exposure",
    }


def test_every_profile_selects_a_non_empty_set(corpus):
    """THE BUG THIS CATCHES: a profile matching zero templates runs nothing.

    An empty scan is reported identically to a clean target, so a profile with no members is
    not a cosmetic gap -- it is a false "we are secure".
    """
    for profile in E.PROFILES:
        selected = E.select_by_profile(corpus, profile.id)
        assert selected, "profile %r selected ZERO templates" % profile.id
        E.assert_selection_non_empty(selected, profile.id)


def test_full_web_api_selects_the_whole_corpus(corpus):
    assert len(E.select_by_profile(corpus, "full-web-api")) == 102


def test_quick_recon_is_a_strict_subset(corpus):
    quick = set(t.id for t in E.select_by_profile(corpus, "quick-recon"))
    full = set(t.id for t in E.select_by_profile(corpus, "full-web-api"))
    assert quick < full, "quick recon must be fewer templates than a full audit"


def test_unknown_profile_is_an_error_not_a_fallback(corpus):
    """A typo must not silently run everything -- 'more than requested' is a safety problem."""
    with pytest.raises(k3.Ka3kou3Error):
        E.select_by_profile(corpus, "quick_recon_typo")


def test_empty_selection_raises():
    with pytest.raises(k3.Ka3kou3Error):
        E.assert_selection_non_empty([])


def test_custom_filter_is_intersection():
    """ids AND tags AND severity means all of them, not any."""
    tpls = [
        type("T", (), {"id": "a", "tags": ["cve"], "severity": "high", "category": ""})(),
        type("T", (), {"id": "b", "tags": ["cve"], "severity": "low", "category": ""})(),
        type("T", (), {"id": "c", "tags": ["panel"], "severity": "high", "category": ""})(),
    ]
    out = E.custom_filter(tpls, tags=["cve"], severities=["high"])
    assert [t.id for t in out] == ["a"]


# ======================================================================= masking
def test_poc_masks_headers_and_json_secrets():
    """A PoC is stored, shown to a client and emailed in a PDF. It must not BE a credential."""
    poc = E.build_poc(
        "GET /x HTTP/1.1\nAuthorization: Bearer abc123456789\nCookie: sid=SECRETSID\n",
        'HTTP/1.1 200\nSet-Cookie: session=LEAKME\n{"password":"hunter2"}',
    )
    blob = poc["request"] + poc["response"]
    for secret in ("abc123456789", "SECRETSID", "LEAKME", "hunter2"):
        assert secret not in blob, "%r survived masking" % secret
    assert poc["redactions"] >= 4


def test_poc_masks_known_key_shapes():
    poc = E.build_poc("", "AKIAIOSFODNN7EXAMPLE sk_live_abcdefgh12345678")
    assert "AKIAIOSFODNN7EXAMPLE" not in poc["response"]
    assert "sk_live_abcdefgh12345678" not in poc["response"]


def test_poc_truncation_is_reported():
    poc = E.build_poc("A" * 5000, "ok")
    assert poc["truncated"] is True
    assert len(poc["request"]) < 5000
    assert "[truncated]" in poc["request"]


def test_masking_happens_before_truncation():
    """Truncating first could cut a secret in half and leave the first half unmasked."""
    long_secret = "Authorization: Bearer " + "z" * 60
    poc = E.build_poc(long_secret, "", limit=40)
    assert "z" * 60 not in poc["request"]


# ========================================================================= diff
def _f(tid, asset="app.acme.ma", matched="/x", status=""):
    return type("F", (), {
        "template_id": tid, "asset": asset, "matched_on": matched, "status": status,
    })()


def test_diff_reports_new_fixed_unchanged():
    before = [_f("t1"), _f("t2")]
    after = [_f("t2"), _f("t3")]
    d = E.diff_runs(after, before)
    assert d.to_dict()["counts"] == {"new": 1, "fixed": 1, "unchanged": 1}
    assert d.had_baseline is True


def test_first_scan_does_not_claim_everything_was_fixed():
    d = E.diff_runs([_f("t1")], [])
    assert d.had_baseline is False
    assert d.fixed == [], "with no baseline nothing can be 'fixed'"


def test_false_positives_do_not_reappear_as_new():
    """A dismissed finding must stay dismissed, or the dismissal is pointless."""
    before = [_f("t1", status="false_positive")]
    after = [_f("t1")]
    d = E.diff_runs(after, before)
    assert d.new == []


def test_fingerprint_ignores_evidence_text():
    """Evidence contains timestamps and session ids; a diff keyed on it would flag everything."""
    a = type("X", (), {"template_id": "t", "asset": "a", "matched_on": "/p",
                       "evidence": "Jan 1"})()
    b = type("X", (), {"template_id": "t", "asset": "a", "matched_on": "/p",
                       "evidence": "Feb 2"})()
    assert E.fingerprint(a) == E.fingerprint(b)


# ======================================================================= retest
def test_retest_runs_only_the_findings_template():
    """Running 102 templates to answer 'is THIS still there' is an unrequested scan."""
    assert E.retest_targets(_f("actuator-env-exposed")) == ["actuator-env-exposed"]


def test_retest_unreachable_is_unverified_not_fixed():
    """The most damaging possible bug: a network blip closing a real finding."""
    assert E.retest_verdict(_f("t1"), None) == "unverified"
    assert E.retest_verdict(_f("t1"), _f("t1")) == "still_present"


# ============================================================ false positives
def test_false_positive_requires_a_valid_reason_and_a_reviewer():
    with pytest.raises(k3.Ka3kou3Error):
        E.mark_false_positive(_f("t1"), "because", "me")
    with pytest.raises(k3.Ka3kou3Error):
        E.mark_false_positive(_f("t1"), "not_reproducible", "")

    rec = E.mark_false_positive(_f("t1"), "not_reproducible", "ciso@acme.ma", "checked twice")
    assert rec["status"] == "false_positive"
    assert rec["reason"] == "not_reproducible"
    assert rec["by"] == "ciso@acme.ma"
    assert rec["at"]


def test_false_positives_and_remediated_are_excluded_from_scores():
    findings = [
        _f("t1", status="open"),
        _f("t2", status="false_positive"),
        _f("t3", status="remediated"),
        _f("t4", status="accepted"),  # accepted risk is still a real finding
    ]
    scored = [f.template_id for f in E.scored_findings(findings)]
    assert scored == ["t1", "t4"]


# ====================================================================== limits
def test_rate_limit_takes_the_tighter_cap():
    rl = E.RateLimit(per_host_rps=50.0, global_rps=5.0)
    assert rl.interval() == pytest.approx(0.2)
    rl2 = E.RateLimit(per_host_rps=2.0, global_rps=100.0)
    assert rl2.interval() == pytest.approx(0.5)


def test_zero_rate_limit_is_refused():
    with pytest.raises(k3.Ka3kou3Error):
        E.RateLimit(per_host_rps=0).interval()


def test_time_budget():
    assert E.budget_exceeded(0.0, 59.0, 60) is False
    assert E.budget_exceeded(0.0, 60.0, 60) is True


def test_schedule_key_is_daily_and_stable_within_a_day():
    """A crash-retry must not double-scan a customer host the same day."""
    key = E.schedule_key("c1", "quick-recon")
    assert E.schedule_key("c1", "quick-recon") == key
    assert E.schedule_key("c2", "quick-recon") != key

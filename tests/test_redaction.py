"""Pre-LLM redaction: adversarial tests.

This is a security control, so the tests attack it. Three properties matter more than
any individual pattern:

  1. It must catch the REAL forms. Two defects were found by exactly this test file's
     earlier draft: `\b` before the key alternation silently missed every prefixed
     secret name (`db_password`, `aws_secret_key`), which is the normal form in a .env
     file; and running the header pattern after the structured key patterns stored an
     already-placeholdered original, so restore() emitted a nested placeholder and lost
     the token. Both are pinned below.

  2. It must not eat ordinary prose. A redactor that mangles compliance language is
     unusable, and a test that only checks redaction (never non-redaction) rewards an
     over-eager pattern.

  3. Restore must be exactly reversible. If a placeholder cannot be mapped back, the
     value is lost, which is worse than not redacting it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import redaction as R  # noqa: E402


class TestSecrets:
    @pytest.mark.parametrize("text", [
        "key AKIAIOSFODNN7EXAMPLE here",
        "key ASIAIOSFODNN7EXAMPLE",
    ])
    def test_aws_access_keys(self, text):
        assert R.redact(text).redacted_anything

    def test_gcp_key(self):
        # A GCP API key is 'AIza' plus EXACTLY 35 characters. My first fixture
        # had 36, so it correctly did not match: the fixture was wrong, not the
        # pattern. Fixtures must satisfy the real format or they test nothing.
        assert R.redact("AIza" + "A" * 35).redacted_anything

    def test_github_token(self):
        assert R.redact("ghp_" + "a" * 36).redacted_anything

    def test_slack_token(self):
        assert R.redact("xoxb-1234567890-abcdef").redacted_anything

    def test_jwt(self):
        t = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk1234567890XYZ"
        assert R.redact("Bearer " + t).redacted_anything

    def test_pem_private_key(self):
        pem = ("-----BEGIN RSA PRIVATE KEY-----\n"
               "MIIEowIBAAKCAQEA1234567890\n"
               "-----END RSA PRIVATE KEY-----")
        out = R.redact(pem)
        assert "MIIEowIBAAKCAQEA" not in out.text
        assert out.redacted_anything

    def test_openssh_key(self):
        pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----"
        assert "b3BlbnNzaC1rZXk" not in R.redact(pem).text


class TestPrefixedSecretNames:
    """DEFECT 1 regression. A prefixed key name is the normal form in a .env file, and
    `\b` alone before the alternation missed every one of them."""

    @pytest.mark.parametrize("text", [
        "password=Xy9longvalue",
        "db_password = SuperSecret123!",
        "aws_secret_key: Xy9longvalue",
        "secret_key = Xy9longvalue",
        "api_key: Xy9longvalue",
        "client_secret: abcdef123456",
        "smtp_password=MyMailPass99",
    ])
    def test_prefixed_and_bare_names_both_redact(self, text):
        r = R.redact(text)
        assert r.redacted_anything, "missed: %r" % text
        assert "Xy9longvalue" not in r.text
        assert "SuperSecret123" not in r.text

    def test_key_name_is_preserved_for_diagnosis(self):
        """Knowing WHICH secret leaked is useful; the value must go, the name may stay."""
        out = R.redact("db_password = SuperSecret123!").text
        assert "db_password" in out
        assert "SuperSecret123" not in out

    def test_word_not_containing_a_keyword_is_untouched(self):
        assert not R.redact("notapassword=shouldnotmatch1").redacted_anything


class TestPersonalData:
    def test_email(self):
        r = R.redact("Contact aymen.bouqaffa@acme.ma for the report")
        assert "aymen.bouqaffa@acme.ma" not in r.text
        assert "[REDACTED_EMAIL_1]" in r.text

    def test_multiple_emails_get_distinct_placeholders(self):
        r = R.redact("a@x.ma and b@y.ma")
        assert "[REDACTED_EMAIL_1]" in r.text
        assert "[REDACTED_EMAIL_2]" in r.text

    @pytest.mark.parametrize("text", [
        "Call +212 661 234 567 now",
        "Call 0661234567 now",
        "Call 0522-334455 now",
    ])
    def test_phones(self, text):
        assert R.redact(text).redacted_anything

    def test_moroccan_cin(self):
        r = R.redact("CIN AB123456 issued in Rabat")
        assert "AB123456" not in r.text

    def test_ip_is_opt_in(self):
        text = "asset at 203.0.113.42 responded 200"
        assert not R.redact(text).redacted_anything, "IP redacted without opt-in"
        r = R.redact(text, redact_ips=True)
        assert "203.0.113.42" not in r.text
        assert "[REDACTED_IP_1]" in r.text


class TestProseIsNotMangled:
    """A redactor that eats compliance language is unusable."""

    @pytest.mark.parametrize("text", [
        "The ISO 27001 control A.8.9 requires configuration baselines",
        "Mitigation: rotate the credential and re-run the monitor",
        "SOC 2 CC6.1 requires logical access controls",
        "PCI DSS v4.0 requirement PCIDSS-1.2.1 restricts network access",
        "Remediation: enable MFA for all console users",
        "Loi 09-08 article 24 requires appropriate security measures",
        "Readiness is 41.2 percent across 31 frameworks",
    ])
    def test_ordinary_compliance_text_survives(self, text):
        r = R.redact(text)
        assert r.text == text, "prose was altered: %r -> %r" % (text, r.text)
        assert not r.redacted_anything


class TestAuthHeaders:
    """DEFECT 2 regression: the header pattern must consume the whole value atomically."""

    def test_authorization_value_removed_name_kept(self):
        r = R.redact("Authorization: Bearer sk_live_abcdef1234567890abcdef")
        assert "sk_live" not in r.text
        assert "Authorization" in r.text

    def test_restore_returns_the_real_token_not_a_nested_placeholder(self):
        original = "Authorization: Bearer sk_live_abcdef1234567890abcdef"
        r = R.redact(original)
        back = R.restore(r.text, r.mapping)
        assert back == original
        assert "[REDACTED" not in back, (
            "restore produced a nested placeholder -- the token was lost"
        )

    @pytest.mark.parametrize("header", [
        "Cookie: session=abc123def456",
        "X-Api-Key: zzzz1111yyyy2222",
        "set-cookie: sid=deadbeefcafe",
    ])
    def test_other_credential_headers(self, header):
        assert R.redact(header).redacted_anything

    def test_header_dict_helper(self):
        out = R.redact_headers({"Authorization": "Bearer x", "Accept": "application/json"})
        assert out["Authorization"] == "[REDACTED_HEADER]"
        assert out["Accept"] == "application/json"


class TestRestore:
    def test_round_trip_every_kind(self):
        original = ("Contact a@b.ma, key AKIAIOSFODNN7EXAMPLE, "
                    "db_password=SuperSecret123!, and 0661234567.")
        r = R.redact(original)
        assert R.restore(r.text, r.mapping) == original

    def test_restore_without_mapping_is_identity(self):
        assert R.restore("text", {}) == "text"

    def test_repeated_value_maps_back_to_both_occurrences(self):
        original = "a@b.ma appears twice: a@b.ma"
        r = R.redact(original)
        assert R.restore(r.text, r.mapping) == original


class TestReporting:
    def test_to_dict_never_exposes_the_secrets(self):
        """The report is what a caller logs. It must not carry the values back out."""
        r = R.redact("db_password=SuperSecret123! and a@b.ma")
        report = r.to_dict()
        blob = repr(report)
        assert "SuperSecret123" not in blob
        assert "a@b.ma" not in blob
        assert report["total"] >= 2

    def test_restricted_kinds_report_incomplete(self):
        r = R.redact("a@b.ma", kinds=["email"])
        assert r.complete is False

    def test_full_run_reports_complete(self):
        assert R.redact("a@b.ma").complete is True

    def test_empty_input(self):
        r = R.redact("")
        assert r.text == "" and r.total == 0


class TestSecondPass:
    def test_redacted_output_is_clean_on_a_second_pass(self):
        """If a second pass finds anything, the first pass missed something."""
        samples = [
            "a@b.ma", "AKIAIOSFODNN7EXAMPLE", "db_password=Xy9longvalue",
            "Authorization: Bearer sk_live_abcdef1234567890abcdef",
            "+212 661 234 567", "CIN AB123456",
        ]
        for s in samples:
            r = R.redact(s)
            clean, found = R.assert_clean(r.text)
            assert clean, "second pass found %r in %r" % (found, r.text)

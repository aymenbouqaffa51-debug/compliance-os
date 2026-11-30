"""Tests for the client-facts contract between the API and the gating engine.

The bug these lock down: the ClientIn schema accepted 18 of the Client dataclass's
fields, and the nine it omitted included every fact that decides which frameworks
apply. Because they defaulted, EVERY client created through the API was assessed
with handles_personal_data=True, has_cloud=True, has_source_code=True,
hosts_within_morocco=False -- regardless of what the company actually does.

A Casablanca bookkeeper with no personal data, no cloud workloads and no software
of its own was therefore charged for 19 SOC 2 privacy criteria, 5 processing
integrity criteria, 12 GDPR articles and the PCI card-present controls.

Two invariants follow, and both are cheap to check:

1. **Every fact a condition reads exists on the model and is settable via the API.**
2. **Two clients with different facts must produce different gating.**

Invariant 2 is the one that actually catches regressions, because it fails if any
fact is silently ignored anywhere along the write path.
"""

from __future__ import annotations

import dataclasses
import pathlib
import re

import pytest

from compliance_os import registry, scoring
from compliance_os.models import Client

FRAMEWORK_DIR = (
    pathlib.Path(__file__).resolve().parent.parent / "compliance_os" / "data" / "frameworks"
)


# ---------------------------------------------------------------- invariant 1
class TestGatingFactsExistOnTheModel:
    """A condition that names a missing fact raises ConditionError, and the engine
    then treats the control as APPLICABLE so it is never silently hidden. That is
    the right default for safety and the wrong default for billing."""

    @staticmethod
    def _facts_referenced_by_conditions() -> set[str]:
        known_noise = {
            "and", "or", "not", "in", "is", "None", "True", "False", "client",
            "len", "str", "int", "bool",
        }
        # Sector values appear as quoted literals in conditions, not as attributes.
        sector_literals = {
            "finance", "fintech", "government", "other", "security",
            "transport", "health", "saas", "industry",
        }
        used: set[str] = set()
        for p in FRAMEWORK_DIR.glob("*.yaml"):
            fw = registry.load_framework(p.stem)
            for c in fw.controls:
                if c.applicability == "conditional" and c.condition:
                    used |= set(re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", c.condition))
        return used - known_noise - sector_literals

    def test_every_condition_fact_exists_on_the_client_model(self):
        fields = {f.name for f in dataclasses.fields(Client)}
        referenced = self._facts_referenced_by_conditions()
        # `headcount_num` is legitimately derived in scoring._client_ns, not stored.
        missing = sorted(referenced - fields - {"headcount_num"})
        assert not missing, (
            f"Framework conditions reference facts that do not exist on Client: "
            f"{missing}. Their conditions will raise ConditionError and the controls "
            f"will be reported as applicable to every client."
        )

    def test_headcount_num_is_derived_from_headcount(self):
        c = Client(slug="x", legal_name="X", headcount="42")
        assert scoring._client_ns(c)["headcount_num"] == 42

    def test_headcount_num_is_zero_when_unparseable(self):
        c = Client(slug="x", legal_name="X", headcount="about forty")
        assert scoring._client_ns(c)["headcount_num"] == 0

    def test_transfers_abroad_honours_the_explicit_flag(self):
        """A processor transfer exists even without an export market."""
        c = Client(slug="x", legal_name="X", transfers_abroad=True, export_markets=[])
        assert scoring._client_ns(c)["transfers_abroad"] is True

    def test_transfers_abroad_derives_from_export_markets(self):
        c = Client(slug="x", legal_name="X", transfers_abroad=False, export_markets=["FR"])
        assert scoring._client_ns(c)["transfers_abroad"] is True

    def test_transfers_abroad_false_when_neither(self):
        c = Client(slug="x", legal_name="X", transfers_abroad=False, export_markets=[])
        assert scoring._client_ns(c)["transfers_abroad"] is False


class TestApiSchemaCanExpressEveryFact:
    """The API must be able to carry each fact; a field the API cannot set is a
    field the operator cannot answer, and the engine will use a default instead."""

    @staticmethod
    def _client_in_fields() -> set[str]:
        import sys

        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))
        from app.schemas import ClientIn

        return set(ClientIn.model_fields)

    def test_client_in_covers_the_model(self):
        model_fields = {f.name for f in dataclasses.fields(Client)}
        schema_fields = self._client_in_fields()
        # created_at is server-assigned; domain is API-only (scan target).
        missing = sorted(model_fields - schema_fields - {"created_at"})
        assert not missing, f"ClientIn cannot express: {missing}"

    @pytest.mark.parametrize(
        "field",
        [
            "handles_personal_data", "handles_sensitive_data", "handles_cin",
            "is_public_entity", "is_iiv", "hosts_within_morocco", "has_cloud",
            "has_source_code", "has_employees", "transfers_abroad",
            "offers_to_eu_without_establishment", "processes_children_data",
            "is_joint_controller", "is_group_with_binding_corporate_rules",
            "accepts_card_present_payments",
        ],
    )
    def test_gate_fact_is_settable(self, field):
        assert field in self._client_in_fields(), f"{field} cannot be set via the API"

    def test_client_out_returns_the_gate_facts(self):
        """What the operator can set, the UI must be able to read back."""
        import sys

        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))
        from app.schemas import ClientOut

        out_fields = set(ClientOut.model_fields)
        for field in (
            "handles_personal_data", "has_cloud", "has_source_code",
            "hosts_within_morocco", "transfers_abroad", "handles_cin",
            "export_markets", "engagement",
        ):
            assert field in out_fields, f"ClientOut hides {field}"


# ---------------------------------------------------------------- invariant 2
class TestDifferentClientsGetDifferentGating:
    """The commercially important assertion. If these ever match, a fact is being
    ignored somewhere between the form and the engine."""

    @staticmethod
    def _saas() -> Client:
        """Moroccan fintech selling to the EU: personal data, CIN, cloud, own code."""
        return Client(
            slug="saas", legal_name="SanadPay SARL", sector="fintech",
            headcount="60", export_markets=["FR", "ES"],
            handles_personal_data=True, handles_cin=True,
            has_cloud=True, has_source_code=True, transfers_abroad=True,
        )

    @staticmethod
    def _local() -> Client:
        """Casablanca bookkeeper: no personal data, no cloud, no code, stays in MA."""
        return Client(
            slug="local", legal_name="Compta Atlas", sector="other",
            headcount="4", export_markets=[],
            handles_personal_data=False, has_cloud=False,
            has_source_code=False, hosts_within_morocco=True,
        )

    def _applicable(self, fid: str, client: Client) -> int:
        fw = registry.load_framework(fid)
        return sum(1 for r in scoring.resolve(fw, client) if r["applies"])

    @pytest.mark.parametrize(
        "fid",
        ["soc2-tsc", "iso-27701", "pci-dss-4.0", "dora", "eu-ai-act"],
    )
    def test_framework_gates_differently_for_the_two_clients(self, fid):
        saas = self._applicable(fid, self._saas())
        local = self._applicable(fid, self._local())
        assert saas != local, (
            f"{fid}: both clients got {saas} applicable controls. A fact that should "
            f"separate them is being ignored."
        )

    def test_saas_gets_more_privacy_than_bookkeeper(self):
        saas = self._applicable("iso-27701", self._saas())
        local = self._applicable("iso-27701", self._local())
        assert saas > local, (
            "A company processing personal data must carry more privacy criteria than "
            "one that processes none."
        )

    def test_bookkeeper_gets_no_availability_criteria(self):
        """SOC 2 A1 exists because of cloud workloads. A firm with none owes nothing."""
        fw = registry.load_framework("soc2-tsc")
        rows = scoring.resolve(fw, self._local())
        a1 = [r for r in rows if r["control"].id.startswith("A1.")]
        assert a1, "framework should contain A1 criteria"
        assert all(not r["applies"] for r in a1), (
            "A client with has_cloud=False must not be charged A1 availability criteria"
        )

    def test_bookkeeper_gets_no_processing_integrity_criteria(self):
        fw = registry.load_framework("soc2-tsc")
        rows = scoring.resolve(fw, self._local())
        pi = [r for r in rows if r["control"].id.startswith("PI1.")]
        assert pi
        assert all(not r["applies"] for r in pi), (
            "A client with has_source_code=False must not be charged PI1 criteria"
        )

    def test_bookkeeper_gets_no_cross_border_transfer_criteria(self):
        fw = registry.load_framework("gdpr")
        rows = scoring.resolve(fw, self._local())
        transfer = [r for r in rows if "Art4" in r["control"].id and r["control"].id >= "GDPR-Art44"]
        if transfer:
            assert all(not r["applies"] for r in transfer), (
                "A client that keeps data in Morocco must not be charged "
                "GDPR chapter V transfer articles."
            )

    def test_dora_only_for_financial_sector(self):
        saas = self._applicable("dora", self._saas())
        local = self._applicable("dora", self._local())
        assert saas > 0, "a fintech must be in DORA scope"
        assert local == 0, "a bookkeeping firm must not be charged DORA"


# ---------------------------------------------------- evidence and objective
class TestControlUsabilityAfterSchemaWork:
    """Guards the quality bar that makes a control assessable at all."""

    @pytest.mark.parametrize("fid", ["iso-27001-2022", "soc2-tsc", "gdpr", "loi-09-08"])
    def test_controls_have_objective_and_two_evidence_items(self, fid):
        fw = registry.load_framework(fid)
        problems = [
            c.id for c in fw.controls
            if len(c.objective) < 55 or len(c.evidence) < 2
        ]
        assert not problems, f"{fid}: unusable controls {problems[:8]}"


# ------------------------------------------------- auth boundary robustness
class TestMalformedTokenIsA401NotA500:
    """A bad Authorization header must be rejected at the boundary.

    decode_token used to sign the raw segments with .encode("ascii"). Any non-ASCII
    byte in the header raised UnicodeEncodeError, which is not AuthError, so the
    dependency did not catch it and FastAPI answered 500. That is a log-noise
    generator an attacker can drive at will, and a fingerprinting tell.
    """

    @pytest.mark.parametrize(
        "token",
        [
            "",                    # empty
            "abc",                 # no dots
            "a.b",                 # two segments
            "a.b.c.d",             # four segments
            "héader.payload.sig",  # non-ASCII header
            "ü.ö.ä",               # non-ASCII everywhere
            ".",                   # empty segments
            "..",                  # three empty segments
            "\x00.\x01.\x02",      # control characters
        ],
    )
    def test_raises_autherror_never_unicodeerror(self, token):
        import sys

        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))
        from app import security

        with pytest.raises(security.AuthError):
            security.decode_token(token)

    def test_valid_shaped_token_still_rejects_bad_signature(self):
        import sys

        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))
        from app import security

        # Three ASCII segments with a wrong signature: rejected as a signature
        # problem, proving the ASCII guard did not swallow legitimate tokens.
        with pytest.raises(security.AuthError) as exc:
            security.decode_token("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.wrongsig")
        assert "signature" in str(exc.value).lower()

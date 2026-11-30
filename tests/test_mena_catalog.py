from compliance_os import mena


def test_mena_market_catalog_has_unique_iso_codes_and_morocco_foundation():
    markets = mena.market_catalog()
    codes = [m["code"] for m in markets]
    assert len(codes) == len(set(codes))
    morocco = mena.country_profile("ma")
    assert morocco is not None
    assert morocco["currency"] == "MAD"
    assert morocco["coverage"] == "source_linked_foundation"
    assert {"CNDP", "DGSSI", "Bank Al-Maghrib"}.issubset(set(morocco["regulators"]))


def test_market_profiles_do_not_overstate_legal_coverage():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "compliance_os" / "data" / "frameworks"
    for market in mena.market_catalog():
        if market["code"] == "MA":
            continue
        if market["frameworks"]:
            assert market["coverage"] == "catalogue_assets_only"
            assert market.get("framework_coverage_note")
        else:
            assert market["coverage"] == "market_profile_only"
        # A listed reference asset must exist in this exact release; catalogue presence
        # is not a claim that the legal workflow has been independently validated.
        assert all((root / f"{framework}.yaml").exists() for framework in market["frameworks"])


def test_only_shipped_dispatchers_are_marked_native():
    from backend.app.monitor_dispatch import PROVIDER_BUILDERS

    catalogue = mena.integration_catalog()
    native = set(catalogue["security_connectors"]["native_read_only"])
    assert native == set(PROVIDER_BUILDERS) - {"workspace"}
    assert "atlassian_jira" in catalogue["security_connectors"]["planned_or_partner"]
    assert {"maroc_telecom_cloud", "ovhcloud", "orange_business_cloud", "inwi_cloud"}.issubset(
        set(catalogue["security_connectors"]["planned_or_partner"])
    )
    assert "cmi" in {p["id"] for p in catalogue["payments"]}
    assert catalogue["commercial_enablement_required"] is True


def test_payment_targets_are_not_claimed_as_live_country_support():
    catalogue = mena.integration_catalog()
    assert "payment_coverage_note" in catalogue
    assert all("target_markets" in p for p in catalogue["payments"])
    assert all("countries" not in p for p in catalogue["payments"])


def test_bank_al_maghrib_4w2022_is_not_mislabelled_as_cloud_outsourcing():
    from pathlib import Path
    import yaml

    root = Path(__file__).resolve().parents[1] / "compliance_os" / "data" / "frameworks"
    path = root / "bam-crowdfunding-internal-control-4-w-2022.yaml"
    entry = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert entry["id"] == "bam-crowdfunding-internal-control-4-w-2022"
    assert "crowdfunding" in entry["name"].lower()
    assert entry["controls"] == []
    assert entry["catalogue_type"] == "reference"
    assert "not a generic cloud-outsourcing circular" in entry["description"]

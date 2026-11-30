def test_regional_market_and_integration_catalogues_are_authenticated(owner_client):
    markets = owner_client.get("/api/regional/markets")
    assert markets.status_code == 200, markets.text
    body = markets.json()
    assert any(m["code"] == "MA" for m in body["markets"])
    assert "market profiles" in body["coverage_note"]

    connectors = owner_client.get("/api/regional/integrations")
    assert connectors.status_code == 200, connectors.text
    data = connectors.json()
    assert "aws" in data["security_connectors"]["native_read_only"]
    assert "atlassian_jira" in data["security_connectors"]["planned_or_partner"]
    assert data["commercial_enablement_required"] is True


def test_morocco_transfer_assessment_never_marks_transfer_approved(owner_client):
    response = owner_client.post(
        "/api/regional/morocco/transfer-assessment",
        json={"recipient_country": "United States", "transfer_mechanism": "unknown"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["jurisdiction"] == "MA"
    assert body["adequacy_list"]["status"] == "not_listed"
    assert body["transfer_approved"] is False
    assert body["legal_review_required"] is True
    assert any("Article 44" in item or "F-118" in item for item in body["suggested_actions"])
    assert "cndp.ma" in " ".join(body["official_sources"])


def test_regional_catalogue_rejects_unknown_market(owner_client):
    response = owner_client.get("/api/regional/markets?country_code=ZZ")
    assert response.status_code == 404

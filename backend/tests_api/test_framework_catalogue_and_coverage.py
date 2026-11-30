from collections import defaultdict


def _client_id(client):
    response = client.post("/api/clients", json={"legal_name": "Framework Coverage Workspace", "sector": "fintech"})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_framework_catalogue_distinguishes_control_sets_from_reference_entries(owner_client):
    response = owner_client.get("/api/frameworks")
    assert response.status_code == 200, response.text
    entries = response.json()
    assert len(entries) == 200
    assert sum(item["catalogue_type"] == "curated" for item in entries) == 64
    assert sum(item["catalogue_type"] == "reference" for item in entries) == 136
    assert sum(item["control_count"] for item in entries) == 1054

    by_id = {item["id"]: item for item in entries}
    assert by_id["nist-csf-2.0"]["catalogue_type"] == "curated"
    assert by_id["morocco-dnssi"]["catalogue_type"] == "reference"
    assert by_id["morocco-dnssi"]["region"] == "morocco"
    assert by_id["morocco-dnssi"]["control_count"] == 0
    assert by_id["morocco-dnssi"]["source_url"].startswith("https://")

    reference_entries = [item for item in entries if item["catalogue_type"] == "reference"]
    assert len(reference_entries) >= 60
    assert all(item["control_count"] == 0 for item in reference_entries)
    for current_id in (
        "iso-9001-2026", "iso-27017-2026", "iso-27018-2025",
        "hitrust-csf-11-9", "cri-profile-2-2", "tisax-isa2027",
        "iso-27701-2025", "nist-800-53-5-2-0", "fedramp-2026-consolidated-rules",
    ):
        assert by_id[current_id]["catalogue_type"] == "reference"
        assert by_id[current_id]["source_url"].startswith("https://")
        assert by_id[current_id]["control_count"] == 0


def test_framework_coverage_uses_real_crosswalk_references(owner_client):
    from compliance_os import registry

    groups = defaultdict(list)
    for fid in registry.healthy_framework_ids():
        framework = registry.load_framework(fid)
        for control in framework.controls:
            for ref in control.maps_to:
                groups[ref].append((fid, control.id))

    selected = None
    for _, members in groups.items():
        distinct = {}
        for fid, control_id in members:
            distinct.setdefault(fid, control_id)
        if len(distinct) >= 2:
            selected = list(distinct.items())[:2]
            break
    assert selected, "the shipped curated frameworks should contain crosswalk references"

    client_id = _client_id(owner_client)
    selected_framework_ids = sorted({fid for fid, _ in selected})
    scoped = owner_client.put(
        f"/api/clients/{client_id}/framework-selection",
        json={"framework_ids": selected_framework_ids},
    )
    assert scoped.status_code == 200, scoped.text
    for fid, control_id in selected:
        response = owner_client.patch(
            f"/api/clients/{client_id}/frameworks/{fid}/controls/{control_id}",
            json={"state": "implemented", "notes": "Verified for coverage test."},
        )
        assert response.status_code == 200, response.text

    coverage = owner_client.get(f"/api/clients/{client_id}/frameworks/coverage")
    assert coverage.status_code == 200, coverage.text
    body = coverage.json()
    assert body["summary"]["active_frameworks"] == 2
    assert body["summary"]["shared_mapping_groups"] >= 1
    assert body["matrix"]
    assert body["shared_control_groups"]
    assert all(len(group["framework_ids"]) >= 2 for group in body["shared_control_groups"])
    assert body["mapping_method"].startswith("Shared published control references")

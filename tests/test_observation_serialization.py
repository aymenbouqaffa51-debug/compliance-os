from compliance_os.checks import Observation


def test_observation_round_trip_preserves_source_errors_and_values():
    original = Observation(
        source="github",
        collected_at="2026-11-27T12:00:00Z",
        values={"repository_count": 4},
        errors=["provider timeout"],
        meta={"account_type": "personal"},
    )
    restored = Observation.from_dict(original.to_dict())
    assert restored.source == "github"
    assert restored.collected_at == "2026-11-27T12:00:00Z"
    assert restored.values == {"repository_count": 4}
    assert restored.errors == ["provider timeout"]
    assert restored.meta == {"account_type": "personal"}

"""The public marketing facts must always mirror shipped catalogues."""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))


def test_public_facts_match_the_shipped_catalogues():
    from app.main import app
    from fastapi.testclient import TestClient

    from compliance_os import checks, registry, vuln_engine

    with TestClient(app) as client:
        response = client.get("/api/catalogue/facts")
    assert response.status_code == 200, response.text
    facts = response.json()

    framework_ids = registry.framework_ids()
    loaded_frameworks = [registry.load_framework(fid) for fid in framework_ids]
    curated = [f for f in loaded_frameworks if (getattr(f, "catalogue_type", None) or ("curated" if f.controls else "reference")) == "curated"]
    controls = sum(len(f.controls) for f in curated)
    check_rows = checks.load_checks()
    provider_counts = {}
    for check in check_rows:
        provider = getattr(check, "source", "") or "unknown"
        provider_counts[provider] = provider_counts.get(provider, 0) + 1
    template_stats = vuln_engine.corpus_stats()

    assert facts["frameworks"]["total"] == len(framework_ids)
    assert facts["frameworks"]["curated"] == len(curated)
    assert facts["frameworks"]["reference"] == len(loaded_frameworks) - len(curated)
    assert facts["frameworks"]["controls"] == controls
    assert facts["technical_checks"]["total"] == len(check_rows)
    assert facts["technical_checks"]["providers"] == len(provider_counts)
    assert facts["technical_checks"]["by_provider"] == dict(sorted(provider_counts.items(), key=lambda kv: -kv[1]))
    assert facts["vulnerability_templates"]["total"] == template_stats["count"]
    assert facts["vulnerability_templates"]["validation_errors"] == len(template_stats["problems"])
    assert facts["vulnerability_templates"]["validated"] is (len(template_stats["problems"]) == 0)
    # Do not expose the corpus root, template contents or customer information.
    assert "root" not in facts["vulnerability_templates"]
    assert "problems" not in facts["vulnerability_templates"]


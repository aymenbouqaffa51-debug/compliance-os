"""Contract tests for the actual Ka3kou3 API scan profile/filter resolver."""

from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.routers.ka3kou3 import ScanIn, _resolve_scan_templates, _run_payload  # noqa: E402
from app import models  # noqa: E402
from compliance_os import ka3kou3  # noqa: E402


def test_api_defaults_to_full_profile_and_resolves_all_templates():
    body = ScanIn(workspace_id="workspace-123", target="app.example.ma")
    templates = _resolve_scan_templates(body)
    assert body.profile_id == "full-web-api"
    assert len(templates) == len(ka3kou3.load_templates()[0])


def test_api_profile_and_additional_tags_are_intersected():
    body = ScanIn(
        workspace_id="workspace-123",
        target="app.example.ma",
        profile_id="quick-recon",
        tags=["headers"],
    )
    templates = _resolve_scan_templates(body)
    assert templates
    assert all({tag.lower() for tag in t.tags} & {"headers"} for t in templates)
    assert len(templates) < len(ka3kou3.load_templates()[0])


def test_api_rejects_unknown_profile_instead_of_running_full_corpus():
    body = ScanIn(
        workspace_id="workspace-123",
        target="app.example.ma",
        profile_id="quick_recon_typo",
    )
    with pytest.raises(ka3kou3.Ka3kou3Error, match="unknown profile"):
        _resolve_scan_templates(body)


def test_api_rejects_profile_and_tag_combination_that_selects_nothing():
    body = ScanIn(
        workspace_id="workspace-123",
        target="app.example.ma",
        profile_id="cve-exposure",
        tags=["headers"],
    )
    with pytest.raises(ka3kou3.Ka3kou3Error, match="zero templates|no template matched"):
        _resolve_scan_templates(body)


def test_scan_run_payload_preserves_selected_profile():
    run = models.ScanRun(
        id="run-1", tenant_id="tenant-1", client_id="workspace-123",
        target="app.example.ma", engine_version="Ka3kou3 test",
        profile_id="quick-recon", available=True, duration_seconds=1.0,
        templates_executed=2, requests_made=2, counts="{}", errors="[]",
        created_by="operator@example.ma",
    )
    payload = _run_payload(run, [])
    assert payload["profile_id"] == "quick-recon"


def test_api_exposes_bounded_rate_and_wall_clock_budget_defaults():
    body = ScanIn(workspace_id="workspace-123", target="app.example.ma")
    assert body.rate_limit_rps == 2.0
    assert body.wall_clock_budget_s == 120
    assert body.request_timeout_s == 8.0


def test_api_rejects_rate_or_budget_outside_engine_bounds():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        ScanIn(workspace_id="workspace-123", target="app.example.ma", rate_limit_rps=9)
    with pytest.raises(ValidationError):
        ScanIn(workspace_id="workspace-123", target="app.example.ma", wall_clock_budget_s=0)
    with pytest.raises(ValidationError):
        ScanIn(workspace_id="workspace-123", target="app.example.ma", request_timeout_s=30)


def test_ka3kou3_wrapper_forwards_limits_to_http_engine(monkeypatch):
    seen = {}

    def fake_run(asset, templates, **kwargs):
        seen.update(kwargs)
        return ka3kou3.vuln_engine.RunResult(asset=asset)

    monkeypatch.setattr(ka3kou3.vuln_engine, "run", fake_run)
    ka3kou3.scan(
        "app.example.ma", [], rate_limit_rps=1.25,
        wall_clock_budget_s=45, request_timeout_s=6.5,
    )
    assert seen["rate_limit_rps"] == 1.25
    assert seen["wall_clock_budget_s"] == 45
    assert seen["request_timeout_s"] == 6.5

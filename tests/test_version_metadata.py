"""One release version, four places that must agree.

WHY THIS EXISTS
The RC audit found the version scattered across the tree: `pyproject.toml` said
4.0.0, `/api/health` said 4.0.0, `frontend/package.json` said 2.0.0, and the README
said nothing at all. None of those is cosmetic by itself; together they mean an
operator cannot answer "what am I running?" from any single surface, and a support
conversation starts with guessing.

A version string is exactly the kind of value that drifts back the moment someone
bumps one file, so it is asserted rather than documented.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXPECTED = "20.0.0"


def _pyproject_version() -> str:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return data["project"]["version"]


def _package_json_version() -> str:
    data = json.loads((ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    return data["version"]


def _health_version() -> str:
    """Read APP_VERSION from source, without importing the app (no DB side effects).

    7.3.5 introduced a single `APP_VERSION` module constant that the FastAPI app, the
    /api/health payload and health.app_version() all read. The old test looked for a
    literal inside `health()`, which no longer exists -- and pinning the version in two
    places inside one file is exactly the drift this test was written to prevent.
    """
    src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
    m = re.search(r'^APP_VERSION\s*=\s*"([^"]+)"', src, re.M)
    assert m, "could not locate APP_VERSION in backend/app/main.py"
    return m.group(1)


def _readme_version() -> str:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    m = re.search(r"\*\*Version (\d+\.\d+\.\d+)\*\*", text)
    assert m, "README.md does not state its version as **Version X.Y.Z**"
    return m.group(1)


def test_pyproject_version():
    assert _pyproject_version() == EXPECTED


def test_frontend_package_version():
    assert _package_json_version() == EXPECTED


def test_api_health_version_will_report_the_release():
    assert _health_version() == EXPECTED


def test_readme_states_the_release():
    assert _readme_version() == EXPECTED


def test_all_four_describe_the_same_release():
    seen = {
        "pyproject.toml": _pyproject_version(),
        "frontend/package.json": _package_json_version(),
        "backend/app/main.py (APP_VERSION)": _health_version(),
        "README.md": _readme_version(),
    }
    distinct = set(seen.values())
    assert distinct == {EXPECTED}, (
        "Release version has drifted across surfaces: %r. Bump all four together -- "
        "an operator must be able to answer 'what am I running?' from any one of them."
        % seen
    )


def test_health_endpoint_actually_returns_it():
    """Source inspection is necessary but not sufficient: call the route."""
    backend = ROOT / "backend"
    if str(backend) not in sys.path:
        sys.path.insert(0, str(backend))
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from app.main import app
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        r = client.get("/api/health")
    assert r.status_code == 200, r.text
    assert r.json()["version"] == EXPECTED
    assert r.json()["status"] == "ok"


def test_enterprise_report_uses_current_release_version():
    src = (ROOT / "backend" / "app" / "routers" / "enterprise.py").read_text(encoding="utf-8")
    assert '"version": "20.0.0"' in src
    assert "Release 20.0.0" in src


def test_observability_default_release_is_current():
    src = (ROOT / "backend" / "app" / "observability.py").read_text(encoding="utf-8")
    assert 'kratossec@20.0.0' in src

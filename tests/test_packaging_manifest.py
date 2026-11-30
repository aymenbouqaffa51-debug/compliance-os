"""The dependency manifests must be installable, and must agree with each other.

WHY THIS EXISTS
Finding #9 was that `dnspython`, `openpyxl`, `google-api-python-client`,
`google-auth` and `celery` were importable in the development venv but absent from
`backend/requirements.txt`. A container built from that file alone therefore failed at
RUNTIME with ModuleNotFoundError on a code path no build step touched -- the DNS
ownership proof and the GCP collector, to be exact.

While fixing it I broke the file myself: a two-line comment lost its leading `#` on the
second line, which makes pip abort with "Invalid requirement" on a file that looks
perfectly fine in review. That is not a hypothetical -- it happened in this release.
So the manifest is now PARSED by pip's own requirement parser, and the two manifests
that both claim to describe the API are compared, so a pin cannot be added to one and
forgotten in the other.
"""

from __future__ import annotations

import pathlib
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
REQUIREMENTS = ROOT / "backend" / "requirements.txt"
PYPROJECT = ROOT / "pyproject.toml"

# Modules that must be declared because production code imports them on a real path.
# Each entry is (import name, the requirement that provides it).
REQUIRED_RUNTIME_IMPORTS = {
    "dns": "dnspython",
    "openpyxl": "openpyxl",
    "googleapiclient": "google-api-python-client",
    "google.auth": "google-auth",
    "celery": "celery",
    "psycopg": "psycopg",
    "sqlalchemy": "SQLAlchemy",
    "alembic": "alembic",
    "boto3": "boto3",
    "cryptography": "cryptography",
    "yaml": "PyYAML",
    "fastapi": "fastapi",
    "uvicorn": "uvicorn",
}


def _requirement_lines() -> list[str]:
    out = []
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        out.append(s)
    return out


def _declared_names() -> set[str]:
    """Normalised project names from requirements.txt."""
    names = set()
    for raw in _requirement_lines():
        # strip extras and version specifiers: celery[redis]==5.4.0 -> celery
        base = raw.split(";")[0].strip()
        for sep in ("[", "==", ">=", "<=", "~=", "!=", ">", "<", "@"):
            if sep in base:
                base = base.split(sep)[0]
        names.add(base.strip().lower())
    return names


def test_every_requirement_line_is_parseable():
    """A comment missing its `#` makes pip abort on a file that reviews cleanly."""
    from pip._vendor.packaging.requirements import Requirement

    invalid = []
    for raw in _requirement_lines():
        try:
            Requirement(raw)
        except Exception as exc:
            invalid.append("%r (%s)" % (raw, exc))
    assert not invalid, (
        "backend/requirements.txt contains lines pip cannot parse. This usually means a "
        "comment lost its leading '#': " + "; ".join(invalid)
    )


def test_required_runtime_modules_are_declared():
    """Every module production imports must be an explicit pin."""
    declared = _declared_names()
    missing = [
        requirement
        for module, requirement in REQUIRED_RUNTIME_IMPORTS.items()
        if requirement.lower() not in declared
    ]
    assert not missing, (
        "These packages are imported by production code but not pinned in "
        "backend/requirements.txt, so a container built from it fails at runtime: %r"
        % missing
    )


def test_required_runtime_modules_are_importable_here():
    """Declared is not the same as installed; the venv must actually have them."""
    import importlib.util

    missing = [m for m in REQUIRED_RUNTIME_IMPORTS if importlib.util.find_spec(m) is None]
    # google.auth lives under the `google` namespace; find_spec handles it, but guard
    # against a namespace-package false negative.
    if "google.auth" in missing:
        try:
            import google.auth  # noqa: F401
            missing.remove("google.auth")
        except Exception:
            pass
    assert not missing, (
        f"these declared modules cannot be imported in this environment: {missing}"
    )


def test_pyproject_api_extras_mirror_requirements():
    """One list must not silently outgrow the other."""
    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    api = data["project"]["optional-dependencies"]["api"]

    def norm(spec: str) -> str:
        base = spec.split(";")[0].strip()
        for sep in ("[", "==", ">=", "<=", "~=", "!=", ">", "<", "@"):
            if sep in base:
                base = base.split(sep)[0]
        return base.strip().lower()

    # `dnspython` is deliberately a CORE dependency (the `compliance` CLI's verify
    # path needs it without the API extras), so it lives in [project.dependencies]
    # rather than [api]. A name satisfied in either place is declared; the point of
    # this test is that no pin exists in only ONE manifest.
    core = {norm(s) for s in data["project"]["dependencies"]}
    req = _declared_names()
    extra = {norm(s) for s in api} | core

    only_req = sorted(req - extra)
    only_extra = sorted(extra - req)
    assert not only_req, (
        "pinned in backend/requirements.txt but absent from pyproject [api] extras: %r"
        % only_req
    )
    assert not only_extra, (
        "in pyproject [api] extras but absent from backend/requirements.txt: %r"
        % only_extra
    )


def test_pyproject_declares_python_311_or_higher():
    """The code uses `X | None` and `tomllib`; 3.9 would not run it."""
    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    spec = data["project"]["requires-python"]
    assert ">=3.11" in spec or ">=3.12" in spec, (
        "requires-python says %r but the code needs 3.11+ (PEP 604 unions, tomllib)" % spec
    )



def test_release_packager_excludes_credential_key_and_private_data():
    import importlib.util
    script = ROOT / "scripts" / "build_release.py"
    spec = importlib.util.spec_from_file_location("build_release_manifest_test", script)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.is_excluded_file(".credential_key")
    assert ".credential_key" in module.FORBIDDEN_IN_ARCHIVE
    assert module.is_excluded_file(".env")
    assert not module.is_excluded_file(".env.prod.example")

"""Fingerprint confidence tiers and identifier construction.

The rule this suite protects: a product name is not a version, and a dependency
range is not a version. Every place where the code could over-claim is pinned here,
because an over-claim becomes a false vulnerability in a customer's report.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import fingerprint as fp  # noqa: E402


class TestCpe:
    def test_full_cpe_is_well_formed(self):
        assert fp.build_cpe("apache", "http_server", "2.4.49") == (
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        )

    def test_unknown_version_becomes_wildcard(self):
        assert fp.build_cpe("f5", "nginx") == "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"

    def test_components_are_lowercased(self):
        assert "apache" in fp.build_cpe("APACHE", "HTTP_Server", "1.0")

    def test_special_characters_are_escaped(self):
        """An unescaped colon would shift every later field -- a CPE that never
        matches, i.e. a silent false negative."""
        cpe = fp.build_cpe("a", "prod:with:colons", "1.0")
        assert "prod\\:with\\:colons" in cpe

    def test_parse_round_trips(self):
        cpe = fp.build_cpe("apache", "http_server", "2.4.49")
        parsed = fp.parse_cpe(cpe)
        assert parsed["vendor"] == "apache"
        assert parsed["product"] == "http_server"
        assert parsed["version"] == "2.4.49"

    def test_parse_rejects_non_cpe(self):
        assert fp.parse_cpe("not-a-cpe") == {}
        assert fp.parse_cpe("") == {}

    def test_parse_handles_escaped_separators(self):
        parsed = fp.parse_cpe("cpe:2.3:a:v:prod\\:x:1.0:*:*:*:*:*:*:*")
        assert parsed.get("product", "").endswith("x")


class TestPurl:
    def test_npm_purl(self):
        assert fp.build_purl("npm", "lodash", "4.17.20") == "pkg:npm/lodash@4.17.20"

    def test_pypi_purl(self):
        assert fp.build_purl("pypi", "requests", "2.31.0") == "pkg:pypi/requests@2.31.0"

    def test_versionless_purl(self):
        assert fp.build_purl("npm", "lodash") == "pkg:npm/lodash"

    def test_unknown_ecosystem_yields_no_purl(self):
        """Better empty than wrong: a guessed PURL type would query the wrong corpus."""
        assert fp.build_purl("weirdosystem", "thing", "1.0") == ""


class TestHeaderFingerprint:
    def test_bare_product_gives_no_version(self):
        """The central rule: `Server: nginx` must NOT produce a version."""
        [f] = fp.from_http_headers("a.example", {"Server": "nginx"})
        assert f.product == "nginx"
        assert f.version == ""
        assert f.confidence == fp.Confidence.PRODUCT_ONLY
        assert not fp.is_matchable_version(f)

    def test_versioned_banner_gives_probable(self):
        [f] = fp.from_http_headers("a.example", {"Server": "nginx/1.18.0"})
        assert f.version == "1.18.0"
        assert f.confidence == fp.Confidence.PROBABLE
        assert fp.is_matchable_version(f)

    def test_unmatchable_banner_cannot_be_confirmed(self):
        """A banner is never CONFIRMED -- a proxy can rewrite it."""
        [f] = fp.from_http_headers("a.example", {"Server": "Apache/2.4.49"})
        assert f.confidence != fp.Confidence.CONFIRMED

    def test_apache_maps_to_correct_product(self):
        [f] = fp.from_http_headers("a.example", {"Server": "Apache/2.4.49 (Ubuntu)"})
        assert f.product == "http_server"
        assert f.vendor == "apache"
        assert f.version == "2.4.49"

    def test_x_powered_by_is_used(self):
        out = fp.from_http_headers("a.example", {"X-Powered-By": "PHP/8.1.2"})
        assert any(x.product == "php" and x.version == "8.1.2" for x in out)

    def test_no_known_product_yields_nothing(self):
        assert fp.from_http_headers("a.example", {"Server": "AcmeAppliance"}) == []

    def test_headers_are_case_insensitive(self):
        out = fp.from_http_headers("a.example", {"SERVER": "nginx/1.2.3"})
        assert out and out[0].version == "1.2.3"


class TestLockfileFingerprint:
    def test_exact_lockfile_version_is_confirmed(self):
        [f] = fp.from_lockfile("repo", "package-lock.json", [("lodash", "4.17.20")])
        assert f.confidence == fp.Confidence.CONFIRMED
        assert f.version == "4.17.20"
        assert f.purl == "pkg:npm/lodash@4.17.20"

    def test_lockfile_without_version_is_product_only(self):
        [f] = fp.from_lockfile("repo", "requirements.txt", [("requests", "")])
        assert f.confidence == fp.Confidence.PRODUCT_ONLY
        assert not fp.is_matchable_version(f)

    def test_unknown_manifest_yields_nothing(self):
        assert fp.from_lockfile("repo", "notes.txt", [("x", "1.0")]) == []

    def test_ecosystem_detection(self):
        assert fp.ecosystem_for_file("a/b/requirements.txt") == "pypi"
        assert fp.ecosystem_for_file("go.mod") == "golang"
        assert fp.ecosystem_for_file("unknown.txt") == ""


class TestManifestRange:
    def test_caret_range_is_not_a_version(self):
        """`^4.17.0` may resolve to a patched release. Treating it as 4.17.0 is the
        classic false-positive generator."""
        f = fp.from_manifest_dependency("repo", "package.json", "lodash", "^4.17.0")
        assert f.version == ""
        assert f.version_is_range is True
        assert f.confidence == fp.Confidence.POSSIBLE
        assert not fp.is_matchable_version(f)

    def test_tilde_range_is_a_range(self):
        f = fp.from_manifest_dependency("repo", "package.json", "x", "~1.2.3")
        assert f.version_is_range is True

    def test_wildcard_is_a_range(self):
        f = fp.from_manifest_dependency("repo", "package.json", "x", "*")
        assert f.version_is_range is True

    def test_exact_pin_is_probable_not_confirmed(self):
        """Even an exact manifest pin is weaker than a lockfile: the lockfile is what
        actually shipped."""
        f = fp.from_manifest_dependency("repo", "package.json", "x", "1.2.3")
        assert f.version == "1.2.3"
        assert f.confidence == fp.Confidence.PROBABLE
        assert f.confidence != fp.Confidence.CONFIRMED


class TestTlsGivesNoSoftware:
    def test_certificate_does_not_invent_a_product_version(self):
        """A TLS certificate says nothing about the software serving it."""
        f = fp.from_tls_certificate("a.example", ["a.example", "www.a.example"], "Let's Encrypt")
        assert f.product == "tls-certificate"
        assert f.version == ""
        assert not fp.is_matchable_version(f)
        assert "no software version inferred" in f.evidence


class TestDeclared:
    def test_vendor_product_version(self):
        f = fp.from_declared("a", "apache:http_server:2.4.49")
        assert (f.vendor, f.product, f.version) == ("apache", "http_server", "2.4.49")
        assert f.confidence == fp.Confidence.PROBABLE

    def test_space_separated_form(self):
        f = fp.from_declared("a", "nginx 1.18.0")
        assert f.version == "1.18.0"

    def test_product_only(self):
        f = fp.from_declared("a", "nginx")
        assert f.version == ""
        assert f.confidence == fp.Confidence.PRODUCT_ONLY

    def test_product_with_version_is_not_treated_as_vendor(self):
        f = fp.from_declared("a", "nginx:1.18.0")
        assert f.product == "nginx"
        assert f.version == "1.18.0"

    def test_empty_returns_none(self):
        assert fp.from_declared("a", "") is None


class TestMatchabilityGate:
    def test_only_exact_versions_are_matchable(self):
        exact = fp.Fingerprint(asset="a", product="p", version="1.0")
        ranged = fp.Fingerprint(asset="a", product="p", version="", version_is_range=True)
        none = fp.Fingerprint(asset="a", product="p", version="")
        assert fp.is_matchable_version(exact) is True
        assert fp.is_matchable_version(ranged) is False
        assert fp.is_matchable_version(none) is False

    def test_confidence_ordering(self):
        assert fp.CONFIDENCE_RANK[fp.Confidence.CONFIRMED] > fp.CONFIDENCE_RANK[fp.Confidence.PROBABLE]
        assert fp.CONFIDENCE_RANK[fp.Confidence.PROBABLE] > fp.CONFIDENCE_RANK[fp.Confidence.POSSIBLE]
        assert fp.CONFIDENCE_RANK[fp.Confidence.POSSIBLE] > fp.CONFIDENCE_RANK[fp.Confidence.PRODUCT_ONLY]

    def test_to_dict_marks_exactness(self):
        d = fp.Fingerprint(asset="a", product="p", version="1.0").to_dict()
        assert d["has_exact_version"] is True
        d2 = fp.Fingerprint(asset="a", product="p", version_is_range=True).to_dict()
        assert d2["has_exact_version"] is False

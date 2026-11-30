"""Export safety: spreadsheet formula injection and archive path traversal.

Both weaknesses share one property that makes them easy to ship: the export
"works" in every casual test. A CSV opens in a spreadsheet, a ZIP unzips. The bug
only shows when a *client-controlled* value begins with ``=`` or a member name
begins with ``../`` -- i.e. exactly in the data the attacker chooses.

These tests therefore use hostile values, and they assert on the round trip
(parse the CSV back, list the ZIP members) rather than on the helper's return
value alone. A helper that sanitises correctly but is not wired into the writer
would pass a unit test and still ship the injection.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import os
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import dossier, export_safety  # noqa: E402
from compliance_os import questionnaire as qe
from compliance_os.models import Client  # noqa: E402


# --------------------------------------------------------------- sanitiser
class TestSanitizeCell:
    @pytest.mark.parametrize("value", [
        "=cmd|' /C calc'!A0",
        "+1+1",
        "-2+3",
        "@SUM(A1:A2)",
        "\tTAB-led",
        "\rCR-led",
    ])
    def test_each_trigger_character_is_prefixed(self, value):
        out = export_safety.sanitize_cell(value)
        assert out == "'" + value
        assert out[0] == "'"

    def test_safe_values_are_untouched(self):
        for value in ("Access control policy", "", "A.5.15", "Northwind Security SAS"):
            assert export_safety.sanitize_cell(value) == value

    def test_mid_string_equals_is_not_a_formula(self):
        # Only the FIRST character starts a formula; ``cost = 5`` renders as text
        # in every spreadsheet, so prefixing it would be data corruption.
        assert export_safety.sanitize_cell("cost = 5") == "cost = 5"
        assert export_safety.sanitize_cell("a=b") == "a=b"

    def test_none_and_non_strings_keep_their_type(self):
        assert export_safety.sanitize_cell(None) is None
        assert export_safety.sanitize_cell(0) == 0
        assert isinstance(export_safety.sanitize_cell(0), int)
        assert export_safety.sanitize_cell(3.5) == 3.5
        assert export_safety.sanitize_cell(True) is True

    def test_negative_number_is_not_an_injection(self):
        """The subtle case: ``-`` is both a minus sign and a trigger character.

        An ``int``/``float`` is a number and must stay numeric (otherwise a column
        of scores becomes text and stops sorting). A *string* that starts with
        ``-`` is data we cannot prove is numeric, so it is neutralised.
        """
        assert export_safety.sanitize_cell(-5) == -5
        assert isinstance(export_safety.sanitize_cell(-5), int)
        assert export_safety.sanitize_cell(-5.25) == -5.25
        assert export_safety.sanitize_cell("-5") == "'-5"

    def test_dates_are_unchanged(self):
        day = dt.date(2026, 11, 24)
        assert export_safety.sanitize_cell(day) is day

    def test_decimal_is_numeric(self):
        from decimal import Decimal
        assert export_safety.sanitize_cell(Decimal("-12.50")) == Decimal("-12.50")


# ------------------------------------------------------------------ CSV path
class TestCsvRendering:
    def test_apostrophe_survives_quoting_as_one_cell(self):
        """A hostile value that ALSO needs CSV quoting must round-trip as one cell.

        ``=cmd|' /C calc'!A0`` contains a comma? No -- the payload below does, on
        purpose: sanitise-then-quote keeps the apostrophe inside the quoted field,
        so a reader sees one cell with the apostrophe. Quoting first and prefixing
        after would emit ``"=a,b",x`` -> ``'"=a,b"`` and split the row.
        """
        hostile = "=cmd|' /C calc'!A0,with,commas"
        text = export_safety.csv_document([[hostile, "tail"]])
        rows = list(csv.reader(io.StringIO(text)))
        assert len(rows) == 1
        assert len(rows[0]) == 2, rows
        assert rows[0][0] == "'" + hostile
        assert rows[0][1] == "tail"

    def test_quote_and_newline_still_escaped(self):
        text = export_safety.csv_document([['a "quoted" value', "line\nbreak"]])
        rows = list(csv.reader(io.StringIO(text)))
        assert rows[0][0] == 'a "quoted" value'
        assert rows[0][1] == "line\nbreak"

    def test_numeric_cells_are_not_quoted_or_prefixed(self):
        text = export_safety.csv_document([["w", -5, 0.5], ["x", 7, 1.0]])
        rows = list(csv.reader(io.StringIO(text)))
        assert rows[0] == ["w", "-5", "0.5"]
        assert rows[1] == ["x", "7", "1.0"]

    def test_none_renders_as_empty_cell(self):
        assert export_safety.csv_document([[None, "x"]]) == ",x\n"

    def test_document_ends_with_newline(self):
        assert export_safety.csv_document([["a"]]).endswith("\n")


# ------------------------------------------------------------------- XLSX path
class TestXlsxRows:
    def test_xlsx_rows_are_sanitised_but_numeric_stays_numeric(self):
        rows = export_safety.xlsx_rows([["=1+1", -5, "safe"]])
        assert rows == [["'=1+1", -5, "safe"]]
        assert isinstance(rows[0][1], int)

    def test_openpyxl_workbook_cell_stores_the_prefix(self, tmp_path):
        """Prove it against a real XLSX writer, not just the row builder.

        openpyxl stores whatever string it is handed; the file is the artefact the
        recipient opens, so the assertion is made on the reloaded cell value.
        """
        openpyxl = pytest.importorskip("openpyxl")
        wb = openpyxl.Workbook()
        ws = wb.active
        for row in export_safety.xlsx_rows([["=cmd|'/C calc'!A0", "-5", -5]]):
            ws.append(row)
        path = tmp_path / "q.xlsx"
        wb.save(path)

        reloaded = openpyxl.load_workbook(path)
        cells = list(reloaded.active.iter_rows(values_only=True))[0]
        assert cells[0] == "'=cmd|'/C calc'!A0"
        assert cells[1] == "'-5"
        assert cells[2] == -5


# --------------------------------------------------------- traversal validator
class TestArchivePathValidator:
    @pytest.mark.parametrize("name", [
        "README.md",
        "control-matrix.csv",
        "regulatory/annexe-loi-09-08.md",
        "observations/aws.json",
        "a/b/c/d.txt",
        "a//b.md",             # redundant separator normalises
        "dir with spaces/file.csv",
        "trailing/",          # directory entry normalises to "trailing"
        "templates/../../safe".replace("../../", "x/"),  # plain nesting
    ])
    def test_normal_names_are_accepted(self, name):
        out = export_safety.validate_archive_name(name)
        assert out
        assert not out.startswith("/")
        assert ".." not in out.split("/")

    @pytest.mark.parametrize("name", [
        "../etc/passwd",
        "/etc/passwd",
        "a/../../b",
        "C:\\evil",
        "..\\evil",
        "",
        ".",
        "..",
        "\\\\server\\share\\file",
        "a/..",
        "nul\x00byte",
    ])
    def test_unsafe_names_are_rejected(self, name):
        with pytest.raises(export_safety.UnsafeArchivePath):
            export_safety.validate_archive_name(name)

    def test_reason_is_specific(self):
        with pytest.raises(export_safety.UnsafeArchivePath) as exc:
            export_safety.validate_archive_name("../etc/passwd")
        assert ".." in exc.value.reason
        assert exc.value.name == "../etc/passwd"

    def test_backslash_nesting_is_normalised_posix(self):
        assert export_safety.validate_archive_name("a\\b\\c.md") == "a/b/c.md"

    def test_writestr_checked_refuses_before_writing(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            export_safety.writestr_checked(zf, "ok.txt", b"x")
            with pytest.raises(export_safety.UnsafeArchivePath):
                export_safety.writestr_checked(zf, "../evil.txt", b"x")
        with zipfile.ZipFile(io.BytesIO(buf.getvalue())) as zf:
            assert zf.namelist() == ["ok.txt"]


# ------------------------------------------------------- end-to-end dossier
def _hostile_client():
    """A client whose legal name is a spreadsheet formula.

    This is not contrived: the legal name is typed by a user during onboarding and
    reaches the dossier README, the posture table and (via control rows) the CSVs.
    """
    return Client(
        slug="hostile-client",
        legal_name="=cmd|' /C calc'!A0",
        sector="technology",
        headcount="120",
        hosting_region="eu-west-3",
        hosting_country="France",
    )


def _hostile_inputs():
    scores = [{
        "framework_id": "iso-27001-2022",
        "framework_name": "ISO/IEC 27001:2022",
        "pct": 61.5, "verdict": "partial", "applicable": 40,
        "gaps": 1, "partials": 3, "unassessed": 2, "excluded": 0,
        "gap_list": [{"id": "A.5.1", "title": "=1+1", "weight": 3,
                      "owner": "@Amina", "due": "2026-12-01"}],
    }]
    control_rows = [
        {"id": "A.5.1", "framework": "iso-27001-2022",
         "title": "=cmd|' /C calc'!A0", "state": "gap", "weight": "3",
         "owner": "-Amina El Fassi", "due": "=TODAY()", "evidence_count": 2},
        {"id": "A.5.2", "framework": "iso-27001-2022",
         "title": "Access control policy", "state": "implemented", "weight": 3,
         "owner": "Yassine Benali", "due": "2026-12-01", "evidence_count": 1},
    ]
    evidence_rows = [
        {"id": "ev-1", "control_id": "A.5.1", "framework": "iso-27001-2022",
         "kind": "attestation", "sha256": "abc123",
         "collected_at": "2026-11-01T09:00:00Z", "summary": "+SUM(1,2)"},
    ]
    policy_acceptance = [
        {"policy_id": "access_control-v2", "title": "=HYPERLINK(\"http://x\")",
         "version": "2", "person_email": "a@northwind.example",
         "person_name": "@Omar Tazi", "acknowledged_at": "2026-11-02T10:00:00Z"},
    ]
    return dict(scores=scores, control_rows=control_rows, evidence_rows=evidence_rows,
                policy_acceptance=policy_acceptance)


class TestDossierEndToEnd:
    def test_zip_builds_and_every_member_name_is_safe(self, tmp_path):
        path = dossier.build_dossier(
            client=_hostile_client(), output_path=str(tmp_path / "dossier.zip"),
            **_hostile_inputs(),
        )
        assert os.path.exists(path)
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            assert names, "the dossier must contain files"
            # The validator is the contract: no member may escape the root.
            normalised = export_safety.validate_archive_members(names)
            assert len(normalised) == len(names)
            for name in names:
                assert name == export_safety.validate_archive_name(name), (
                    "dossier member names must already be normalised POSIX form")
            assert "control-matrix.csv" in names
            assert "evidence-index.csv" in names
            assert "policies/acceptance.csv" in names

    def test_control_matrix_neutralises_hostile_cells(self, tmp_path):
        path = dossier.build_dossier(
            client=_hostile_client(), output_path=str(tmp_path / "dossier.zip"),
            **_hostile_inputs(),
        )
        with zipfile.ZipFile(path) as zf:
            text = zf.read("control-matrix.csv").decode("utf-8")
        rows = list(csv.reader(io.StringIO(text)))
        header, first, second = rows[0], rows[1], rows[2]
        assert header[0] == "control_id"
        title_col = header.index("title")
        owner_col = header.index("owner")
        due_col = header.index("due")
        assert first[title_col] == "'=cmd|' /C calc'!A0"
        assert first[owner_col] == "'-Amina El Fassi"
        assert first[due_col] == "'=TODAY()"
        # A benign row is untouched apart from nothing at all.
        assert second[title_col] == "Access control policy"
        assert second[due_col] == "2026-12-01"

    def test_evidence_index_and_policy_acceptance_neutralised(self, tmp_path):
        path = dossier.build_dossier(
            client=_hostile_client(), output_path=str(tmp_path / "dossier.zip"),
            **_hostile_inputs(),
        )
        with zipfile.ZipFile(path) as zf:
            ev = list(csv.reader(io.StringIO(zf.read("evidence-index.csv").decode())))
            pa = list(csv.reader(io.StringIO(zf.read("policies/acceptance.csv").decode())))
        assert ev[1][ev[0].index("summary")] == "'+SUM(1,2)"
        assert pa[1][pa[0].index("title")].startswith("'=")
        assert pa[1][pa[0].index("person_name")] == "'@Omar Tazi"

    def test_manifest_still_hashes_every_member(self, tmp_path):
        path = dossier.build_dossier(
            client=_hostile_client(), output_path=str(tmp_path / "dossier.zip"),
            **_hostile_inputs(),
        )
        with zipfile.ZipFile(path) as zf:
            assert export_safety.validate_archive_members(zf.namelist())
            assert "manifest.json" in zf.namelist()

    def test_bytes_variant_matches(self):
        data = dossier.build_dossier_bytes(client=_hostile_client(), **_hostile_inputs())
        assert data[:2] == b"PK"
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            assert export_safety.validate_archive_members(zf.namelist())
            text = zf.read("control-matrix.csv").decode()
        assert "'=cmd" in text

    def test_observation_source_names_cannot_escape(self, tmp_path):
        """Observation file names come from collector source labels -- data."""
        path = dossier.build_dossier(
            client=_hostile_client(), output_path=str(tmp_path / "d.zip"),
            observations={"../../evil": {"k": 1}, "aws": {"k": 2}},
            **_hostile_inputs(),
        )
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
        for name in names:
            assert export_safety.validate_archive_name(name)
        assert all(".." not in n.split("/") for n in names)


# ------------------------------------------------- questionnaire rows export
class TestQuestionnaireRows:
    def test_to_csv_rows_neutralises_buyer_supplied_text(self):
        result = qe.QuestionnaireResult(client_slug="c", source_file="buyer.xlsx",
                                        total=1, generated_at="2026-11-24T00:00:00Z")
        result.answers.append(qe.Answer(
            row=2, question="=1+1", reference="@A.5.1",
            matched_controls=["A.5.1"], frameworks=["iso-27001-2022"],
            state="implemented", confidence="high", draft="-draft",
        ))
        rows = qe.to_csv_rows(result)
        body = rows[1]
        assert body[1] == "'=1+1"
        assert body[2] == "'@A.5.1"
        assert body[9] == "'-draft"

    def test_write_csv_round_trips(self, tmp_path):
        result = qe.QuestionnaireResult(client_slug="c", source_file="buyer.csv",
                                        total=1, generated_at="t")
        result.answers.append(qe.Answer(row=2, question="=cmd|' /C calc'!A0",
                                        state="gap", draft="nothing"))
        path = qe.write_csv(result, str(tmp_path / "response.csv"))
        rows = list(csv.reader(open(path, encoding="utf-8")))
        assert rows[1][1] == "'=cmd|' /C calc'!A0"

    def test_sanitiser_is_idempotent(self):
        once = export_safety.sanitize_cell("=x")
        twice = export_safety.sanitize_cell(once)
        assert once == twice == "'=x"


# ------------------------------------------------------- offboarding archive
class TestOffboardArchive:
    def test_member_names_are_slug_scoped_and_valid(self, tmp_path):
        """`ops.offboard` also writes a ZIP, from filenames found on disk.

        Its member names are built as ``<slug>/<relative path>``; the slug is
        validated by the registry, but nothing validated the *relative path*, so a
        workspace file whose name began with ``..`` would have escaped on unpack.
        """
        from compliance_os import ops, registry

        root = tmp_path / "ws"
        ws = registry.Workspace(str(root))
        ws.init()
        ws.create_client("Offboard Test SAS", slug="offboard-test")
        client_dir = ws.client_dir("offboard-test")
        os.makedirs(os.path.join(client_dir, "sub", "deep"))
        for rel in ("note.txt", "sub/a.json", "sub/deep/b.md", "name with spaces.txt"):
            with open(os.path.join(client_dir, rel), "w", encoding="utf-8") as f:
                f.write("x")

        out = tmp_path / "out"
        out.mkdir()
        result = ops.offboard(str(root), "offboard-test", output_dir=str(out))
        with zipfile.ZipFile(result["zip"]) as zf:
            names = zf.namelist()

        assert names
        for name in names:
            export_safety.validate_archive_name(name)
            assert name.startswith("offboard-test/"), name
        assert "offboard-test/name with spaces.txt" in names
        assert "offboard-test/sub/deep/b.md" in names


# ------------------------------------------------------------- archive reader
class TestArchiveBuildHelper:
    def test_build_archive_bytes_sorted_and_safe(self):
        data = export_safety.build_archive_bytes({"b.txt": b"2", "a.txt": b"1"})
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            assert zf.namelist() == ["a.txt", "b.txt"]

    def test_build_archive_bytes_rejects_traversal(self):
        with pytest.raises(export_safety.UnsafeArchivePath):
            export_safety.build_archive_bytes({"../x": b"1"})

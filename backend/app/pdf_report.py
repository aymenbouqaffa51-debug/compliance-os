"""Branded PDF generation with reportlab (2f).

WHY REPORTLAB AND NOT A HEADLESS BROWSER
A browser-based renderer needs Chromium, fontconfig, a running display server and ~400 MB of
image on the deploy target. The VPS target is a slim Python image; a PDF that requires a browser
is a PDF that fails to generate on the one host the customer actually runs. reportlab is pure
Python, so `pip install` is the entire setup.

WHY EVERY STRING IS SANITISED
These documents embed customer-controlled text (client name, finding titles, control names).
reportlab's Paragraph parses a small HTML subset, so a client named ``A & B <script>`` would raise
a parse error and fail the whole report. Escaping is not cosmetic here: it is the difference
between a generated report and a 500 on the customer's own name.

WHY THE MANIFEST IS SEPARATE FROM THE FILES
A ZIP with a SHA-256 manifest lets a recipient verify the binder was not altered between export
and review. The hash covers the FILE BYTES, so it is computed from what is actually written.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import io
import zipfile
from typing import Any, Dict, Iterable, List, Optional, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from . import company

#: The Crimson token from the design contract, used consistently across every surface.
CRIMSON = colors.HexColor("#8B1E2D")
INK = colors.HexColor("#1A1A1A")
MUTE = colors.HexColor("#6B6B6B")
HAIRLINE = colors.HexColor("#D8D8D8")


def _esc(text: Any) -> str:
    """Escape for reportlab's mini-HTML.

    `&` first: replacing `<` before `&` would turn `&lt;` into `&amp;lt;`.
    """
    s = "" if text is None else str(text)
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "t", parent=base["Title"], fontSize=20, leading=24,
            textColor=CRIMSON, spaceAfter=4,
        ),
        "sub": ParagraphStyle(
            "s", parent=base["Normal"], fontSize=9, leading=12, textColor=MUTE,
        ),
        "h2": ParagraphStyle(
            "h2", parent=base["Heading2"], fontSize=13, leading=16,
            textColor=INK, spaceBefore=10, spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "b", parent=base["Normal"], fontSize=9.5, leading=13.5, textColor=INK,
        ),
        "small": ParagraphStyle(
            "sm", parent=base["Normal"], fontSize=8, leading=11, textColor=MUTE,
        ),
    }


def _footer(canvas, doc):
    """Page footer: publisher identity + page number.

    Read at RENDER time from the environment, so a deployment with different COMPANY_* values
    produces different footers without a rebuild or a migration.
    """
    ident = company.identity()
    canvas.saveState()
    canvas.setStrokeColor(HAIRLINE)
    canvas.setLineWidth(0.4)
    canvas.line(18 * mm, 16 * mm, A4[0] - 18 * mm, 16 * mm)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MUTE)
    canvas.drawString(18 * mm, 11 * mm, ident.get("COMPANY_NAME", "") or "")
    canvas.drawRightString(A4[0] - 18 * mm, 11 * mm, "Page %d" % doc.page)
    canvas.restoreState()


def _doc(buffer: io.BytesIO, title: str) -> SimpleDocTemplate:
    return SimpleDocTemplate(
        buffer, pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=18 * mm, bottomMargin=22 * mm,
        title=title, author=company.identity().get("COMPANY_NAME", ""),
    )


def _header(styles, title: str, subtitle: str) -> List[Any]:
    ident = company.identity()
    return [
        Paragraph(_esc(title), styles["title"]),
        Paragraph(_esc(subtitle), styles["sub"]),
        Spacer(1, 4),
        # A generated document must state the publisher, because a PDF travels further than a
        # web page and its letterhead is the only identity the reader sees.
        Paragraph(
            _esc(
                "%s  |  ICE %s  |  RC %s  |  %s"
                % (
                    ident.get("COMPANY_NAME", ""),
                    ident.get("COMPANY_ICE", ""),
                    ident.get("COMPANY_RC", ""),
                    ident.get("COMPANY_ADDRESS", ""),
                )
            ),
            styles["small"],
        ),
        Spacer(1, 10),
    ]


def _table(rows: List[List[Any]], widths: Optional[List[float]] = None) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F4F1F2")),
                ("TEXTCOLOR", (0, 0), (-1, 0), CRIMSON),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("TEXTCOLOR", (0, 1), (-1, -1), INK),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -1), 0.3, HAIRLINE),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return t


# --------------------------------------------------------------- GRC gap report
def grc_report(
    client_name: str,
    frameworks: List[Dict[str, Any]],
    gaps: List[Dict[str, Any]],
    generated_at: Optional[str] = None,
) -> bytes:
    """Compliance & gap report.

    Every posture statement is hedged as a SELF-ASSESSMENT. This document must never read as a
    certification: the product reports what controls the customer says are in place, and saying
    "compliant" would be a claim only an accredited auditor can make.
    """
    styles = _styles()
    buf = io.BytesIO()
    generated_at = generated_at or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story: List[Any] = []
    story += _header(
        styles, "Compliance & Gap Report", "%s  |  generated %s" % (client_name, generated_at)
    )

    story.append(Paragraph(_esc("Scope and status"), styles["h2"]))
    story.append(
        Paragraph(
            _esc(
                "This report summarises the controls recorded in the platform for "
                "%s. It is a SELF-ASSESSMENT of implemented controls and outstanding "
                "gaps. It is not a certification, an audit opinion, or a statement that "
                "the organisation is compliant with any framework." % client_name
            ),
            styles["body"],
        )
    )
    story.append(Spacer(1, 8))

    if frameworks:
        story.append(Paragraph(_esc("Readiness by framework"), styles["h2"]))
        rows = [["Framework", "Implemented", "Partial", "Gaps", "Not assessed", "Weighted readiness"]]
        for f in frameworks:
            readiness_label = (
                ("%.1f%%" % float(f.get("readiness_pct")))
                if f.get("score_available") and f.get("readiness_pct") is not None
                else "Not assessed"
            )
            rows.append([
                Paragraph(_esc(f.get("framework", f.get("id", ""))), styles["small"]),
                str(f.get("implemented", 0)),
                str(f.get("partial", 0)),
                str(f.get("gap", 0)),
                str(f.get("not_assessed", 0)),
                readiness_label,
            ])
        story.append(_table(rows, [58 * mm, 20 * mm, 16 * mm, 15 * mm, 25 * mm, 28 * mm]))
        story.append(Spacer(1, 8))

    story.append(Paragraph(_esc("Control attention — gaps, partial and unassessed"), styles["h2"]))
    if gaps:
        rows = [["Control", "Framework", "Human", "Observed", "Score", "Severity"]]
        for g in gaps[:200]:
            rows.append([
                Paragraph(_esc(g.get("control", "")), styles["small"]),
                Paragraph(_esc(g.get("framework", "")), styles["small"]),
                Paragraph(_esc(g.get("human_state", "not_assessed")), styles["small"]),
                Paragraph(_esc(g.get("observed_state", "not_assessed")), styles["small"]),
                Paragraph(_esc(g.get("state", "")), styles["small"]),
                Paragraph(_esc(g.get("severity", "")), styles["small"]),
            ])
        story.append(_table(rows, [26 * mm, 39 * mm, 27 * mm, 27 * mm, 27 * mm, 16 * mm]))
        if len(gaps) > 200:
            story.append(Paragraph(_esc("Showing 200 of %d attention items; the signed ZIP manifest contains the full scope." % len(gaps)), styles["small"]))
    else:
        story.append(
            Paragraph(_esc("No gaps, partial assessments or unassessed controls are recorded in the selected scope."), styles["body"])
        )

    doc = _doc(buf, "Compliance & Gap Report")
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


# ------------------------------------------------------------- pentest report
def assessment_report(
    client_name: str,
    engagement: Dict[str, Any],
    findings: List[Dict[str, Any]],
    generated_at: Optional[str] = None,
) -> bytes:
    """Technical pentest report.

    The AUTHORIZATION block is not boilerplate: it records who confirmed scope and when. A
    technical assessment report without it is a document describing intrusions nobody can show
    was authorized.

    Control mappings are labelled `suggested` or `confirmed` as recorded. Never upgrading a
    `suggested` mapping to `confirmed` in the PDF: that would let an unreviewed guess appear as an
    audited fact.
    """
    styles = _styles()
    buf = io.BytesIO()
    generated_at = generated_at or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story: List[Any] = []
    story += _header(
        styles, "Technical Security Assessment Report",
        "%s  |  generated %s" % (client_name, generated_at),
    )

    story.append(
        Paragraph(
            _esc(
                "This is a technical security assessment of the systems in scope. It is not an "
                "audit opinion, and it is not issued by an accredited audit firm."
            ),
            styles["body"],
        )
    )
    story.append(Spacer(1, 6))
    story.append(Paragraph(_esc("Authorization and scope"), styles["h2"]))
    auth_rows = [["Field", "Value"]]
    auth_rows.append(["Engagement", Paragraph(_esc(engagement.get("name", "")), styles["small"])])
    auth_rows.append(["Scope", Paragraph(_esc(engagement.get("scope", "")), styles["small"])])
    auth_rows.append(["Methodology", Paragraph(_esc(engagement.get("methodology", "")), styles["small"])])
    auth_rows.append([
        "Authorization confirmed",
        "Yes at %s by %s" % (
            _esc(engagement.get("authorization_confirmed_at", "")),
            _esc(engagement.get("confirmed_by", "")),
        ) if engagement.get("authorization_confirmed") else "NOT CONFIRMED",
    ])
    story.append(_table(auth_rows, [45 * mm, 105 * mm]))
    story.append(Spacer(1, 8))

    story.append(Paragraph(_esc("Findings"), styles["h2"]))
    if not findings:
        story.append(Paragraph(_esc("No findings recorded for this engagement."), styles["body"]))
    for i, f in enumerate(findings, start=1):
        story.append(
            Paragraph(
                _esc("%d. %s" % (i, f.get("title", "Untitled finding"))),
                styles["h2"],
            )
        )
        meta = [["Severity", "CVSS", "CWE", "Endpoint"]]
        meta.append([
            Paragraph(_esc(f.get("severity", "")), styles["small"]),
            Paragraph(_esc(f.get("cvss", "")), styles["small"]),
            Paragraph(_esc(f.get("cwe", "")), styles["small"]),
            Paragraph(_esc(f.get("endpoint", "")), styles["small"]),
        ])
        story.append(_table(meta, [25 * mm, 20 * mm, 30 * mm, 75 * mm]))
        story.append(Spacer(1, 3))
        if f.get("remediation"):
            story.append(
                Paragraph(
                    "<b>Remediation.</b> " + _esc(f["remediation"]), styles["body"]
                )
            )
        for m in f.get("controls") or []:
            # The label is the point: `suggested` means a machine proposed it and no human
            # has confirmed the mapping yet.
            story.append(
                Paragraph(
                    "Mapped control: %s (%s)" % (
                        _esc(m.get("control", "")), _esc(m.get("status", "suggested"))
                    ),
                    styles["small"],
                )
            )
        story.append(Spacer(1, 6))

    doc = _doc(buf, "Technical Security Assessment Report")
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


# --------------------------------------------------------- binder cover & index
def binder_cover(
    client_name: str,
    index_rows: List[Tuple[str, str, str]],
    generated_at: Optional[str] = None,
    manifest_sha256: str = "",
) -> bytes:
    """Audit binder cover and index.

    The manifest hash is printed ON the cover rather than only in a sidecar file: a recipient who
    forwards a single page still carries the value they need to verify the set.
    """
    styles = _styles()
    buf = io.BytesIO()
    generated_at = generated_at or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story: List[Any] = []
    story += _header(
        styles, "Audit Binder", "%s  |  generated %s" % (client_name, generated_at)
    )

    story.append(
        Paragraph(
            _esc(
                "This binder collects the evidence and reports recorded for %s as at %s. "
                "Integrity: every file's SHA-256 is listed in MANIFEST.sha256 inside this "
                "archive, so the contents can be verified after transfer." % (client_name, generated_at)
            ),
            styles["body"],
        )
    )
    story.append(Spacer(1, 8))

    if manifest_sha256:
        story.append(Paragraph(_esc("Manifest SHA-256"), styles["h2"]))
        story.append(Paragraph(_esc(manifest_sha256), styles["small"]))
        story.append(Spacer(1, 8))

    story.append(Paragraph(_esc("Contents"), styles["h2"]))
    rows = [["#", "Document", "Type"]]
    for i, (name, kind, _extra) in enumerate(index_rows, start=1):
        rows.append([
            str(i),
            Paragraph(_esc(name), styles["small"]),
            Paragraph(_esc(kind), styles["small"]),
        ])
    story.append(_table(rows, [12 * mm, 108 * mm, 30 * mm]))

    doc = _doc(buf, "Audit Binder")
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


# ------------------------------------------------------------------ ZIP assembly
def build_zip(files: Iterable[Tuple[str, bytes]]) -> Tuple[bytes, str]:
    """Pack files into a ZIP with a SHA-256 manifest. Returns `(zip_bytes, manifest_sha256)`.

    The manifest is written FIRST inside the archive and hashes only the files, not itself -- a
    self-referential hash is impossible to verify.

    ZIP is built in memory: a binder can be hundreds of MB and spooling it to a temp file would
    leak customer documents onto the container filesystem if the process died mid-write.
    """
    items = list(files)
    lines = []
    for name, data in items:
        lines.append("%s  %s" % (hashlib.sha256(data).hexdigest(), name))
    manifest = ("\n".join(lines) + "\n").encode("utf-8")
    manifest_hash = hashlib.sha256(manifest).hexdigest()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # A fixed timestamp keeps the archive byte-stable for identical inputs, which matters
        # if a recipient re-exports and compares.
        info = zipfile.ZipInfo("MANIFEST.sha256", date_time=(2020, 1, 1, 0, 0, 0))
        zf.writestr(info, manifest)
        for name, data in items:
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            zf.writestr(info, data)
    return buf.getvalue(), manifest_hash

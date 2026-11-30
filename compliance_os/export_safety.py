"""Safety helpers for every tabular and archive export the product produces.

Two related export weaknesses are handled here, in one place, because both are
the kind of bug that gets fixed in one writer and silently re-introduced by the
next one:

1. **Spreadsheet formula injection.** A spreadsheet application treats a cell
   whose *first* character is ``=``, ``+``, ``-``, ``@``, TAB or CR as a formula
   (or as a DDE/command payload). Client-controlled text reaches our exports
   verbatim: a control title, a policy name, a vendor name, a person's name on a
   policy acknowledgement, a questionnaire question. An auditor -- or anyone the
   client emails the bundle to -- opens ``control-matrix.csv`` in Excel and a
   cell like ``=cmd|' /C calc'!A0`` is executed on *their* machine. The export is
   the delivery vehicle, so the export has to neutralise it.

   The convention every spreadsheet honours is a leading apostrophe: the cell
   then holds text, and the apostrophe is consumed by the application rather
   than displayed. We prefix, we do not strip or rewrite the value, so the
   auditor still sees the real (hostile) string -- the point is to make it inert,
   not to hide it.

2. **Archive path traversal.** A ZIP member name is attacker-controlled anywhere
   the name is derived from data (a client slug, an observation source name, a
   policy id). ``../`` segments, absolute paths and Windows drive/UNC forms turn
   "unzip this bundle" into "write outside the extraction directory".

Everything that writes a CSV, XLSX or ZIP must go through this module; so must
anything that reads back an archive whose names we did not author ourselves.
"""

from __future__ import annotations

import datetime as _dt
import io
import numbers
import posixpath
import re
import zipfile
from typing import Any, Iterable, List, Mapping, Sequence

__all__ = [
    "TRIGGER_CHARS",
    "UnsafeArchivePath",
    "sanitize_cell",
    "sanitize_row",
    "sanitize_rows",
    "csv_cell",
    "csv_document",
    "xlsx_rows",
    "validate_archive_name",
    "validate_archive_members",
    "writestr_checked",
    "write_checked",
    "build_archive_bytes",
]


# --------------------------------------------------------------------------- #
# 1. Spreadsheet formula injection
# --------------------------------------------------------------------------- #
#: The six characters a spreadsheet may interpret when they open a cell:
#: ``=`` formula, ``+``/``-`` legacy formula form, ``@`` function/DDE form,
#: TAB and CR as leading control characters used to slip past naive filters.
TRIGGER_CHARS = ("=", "+", "-", "@", "\t", "\r")

_ESCAPE_PREFIX = "'"

# Types whose ``str()`` form is a literal we must not touch. A negative number is
# a number, not an injection: ``-5`` (int) stays ``-5``, while ``"-5"`` (text
# that merely looks numeric) is prefixed. This distinction is the whole reason
# this helper cannot be a one-line ``startswith`` check.
_NUMERIC_TYPES = (bool, int, float, complex, numbers.Number)
_TEMPORAL_TYPES = (_dt.date, _dt.datetime, _dt.time, _dt.timedelta)


def sanitize_cell(value: Any) -> Any:
    """Return ``value`` made inert for a spreadsheet consumer.

    * ``None``, booleans, real numbers (int/float/Decimal/...) and date/time
      values are returned **unchanged** -- a negative number is not a formula.
    * A ``str`` whose first character is one of :data:`TRIGGER_CHARS` gets a
      single leading apostrophe.
    * Any other object is rendered with ``str()`` first and then treated as
      text (that is what a CSV/XLSX writer would store anyway).

    Only the *first* character matters: ``"cost = 5"`` is untouched, because no
    spreadsheet interprets a formula that does not start the cell.
    """
    if value is None:
        return None
    if isinstance(value, _NUMERIC_TYPES) or isinstance(value, _TEMPORAL_TYPES):
        return value
    text = value if isinstance(value, str) else str(value)
    if text[:1] in TRIGGER_CHARS:
        return _ESCAPE_PREFIX + text
    return text


def sanitize_row(row: Sequence[Any]) -> List[Any]:
    """Sanitise every cell of one row, preserving the original types."""
    return [sanitize_cell(cell) for cell in row]


def sanitize_rows(rows: Iterable[Sequence[Any]]) -> List[List[Any]]:
    """Sanitise a whole table. Header rows go through untouched in practice
    (no header starts with a trigger character) but are routed through the same
    function so there is exactly one path."""
    return [sanitize_row(row) for row in rows]


# --------------------------------------------------------------------------- #
# CSV rendering
# --------------------------------------------------------------------------- #
def csv_cell(value: Any) -> str:
    """Render one cell as CSV text: sanitise first, then quote.

    Order matters. Sanitising after quoting would put the apostrophe outside the
    quoted field and change the cell count; quoting after sanitising keeps the
    apostrophe *inside* the field, so the round trip through :func:`csv.reader`
    still yields exactly one cell whose text is ``'=x``.
    """
    safe = sanitize_cell(value)
    text = "" if safe is None else str(safe)
    if any(ch in text for ch in (",", '"', "\n", "\r")):
        return '"' + text.replace('"', '""') + '"'
    return text


def csv_document(rows: Iterable[Sequence[Any]], newline: str = chr(10)) -> str:
    """Serialise a table to CSV text with formula-injection protection.

    ``newline`` defaults to LF so a bundle produced on Windows and read on Linux
    hashes identically; the existing dossier writer used LF explicitly.
    """
    return newline.join(",".join(csv_cell(c) for c in row) for row in rows) + newline


# --------------------------------------------------------------------------- #
# XLSX
# --------------------------------------------------------------------------- #
def xlsx_rows(rows: Iterable[Sequence[Any]]) -> List[List[Any]]:
    """The rows to hand to an ``openpyxl`` worksheet writer.

    openpyxl stores whatever it is given: a literal ``=cmd|...`` string becomes a
    cell value that Excel evaluates on open, exactly like CSV. So XLSX writers
    must use this instead of the raw rows. Numbers stay numbers (so a column
    keeps its numeric type and sorts correctly) because :func:`sanitize_cell`
    does not stringify them.
    """
    return sanitize_rows(rows)


# --------------------------------------------------------------------------- #
# 2. Archive path traversal
# --------------------------------------------------------------------------- #
class UnsafeArchivePath(ValueError):
    """Raised when an archive member name could escape the extraction root."""

    def __init__(self, name: Any, reason: str):
        self.name = name
        self.reason = reason
        super().__init__("unsafe archive path %r: %s" % (name, reason))


_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")


def validate_archive_name(name: str) -> str:
    """Validate one ZIP member name and return its normalised POSIX form.

    Rejected, with :class:`UnsafeArchivePath`:

    * anything that is not a non-empty string (or contains NUL),
    * absolute POSIX paths (``/etc/passwd``),
    * Windows drive-letter (``C:\\evil``) and UNC (``\\\\host\\share``) forms,
    * any ``..`` path segment (``../x``, ``a/../../b``, ``..\\evil``),
    * names that normalise to nothing (``""``, ``"."``) or that still escape the
      root after normalisation.

    Accepted and normalised: ordinary nested names (``regulatory/annexe.md``),
    including redundant separators (``a//b`` -> ``a/b``). Backslashes are
    treated as separators for validation, because a Windows-built archive uses
    them and a naive reader on the other side may too.
    """
    if not isinstance(name, str):
        raise UnsafeArchivePath(name, "member name must be a string")
    if not name or not name.strip():
        raise UnsafeArchivePath(name, "member name is empty")
    if "\x00" in name:
        raise UnsafeArchivePath(name, "member name contains a NUL byte")

    # Reject the Windows corpus before separator translation hides the shape.
    if _WINDOWS_DRIVE.match(name):
        raise UnsafeArchivePath(name, "absolute Windows drive path")
    if name.startswith("\\\\"):
        raise UnsafeArchivePath(name, "Windows UNC path")

    candidate = name.replace("\\", "/")
    if candidate.startswith("/"):
        raise UnsafeArchivePath(name, "absolute path")

    segments = candidate.split("/")
    if ".." in segments:
        raise UnsafeArchivePath(name, "path segment '..'")

    normalised = posixpath.normpath(candidate)
    if normalised in ("", ".", ".."):
        raise UnsafeArchivePath(name, "path normalises to the archive root")
    if posixpath.isabs(normalised):
        raise UnsafeArchivePath(name, "absolute path")
    if normalised == ".." or normalised.startswith("../"):
        raise UnsafeArchivePath(name, "path escapes the archive root")
    return normalised


def validate_archive_members(names: Iterable[str]) -> List[str]:
    """Validate a whole name list; returns the normalised names.

    Used on the read side too: a bundle we receive is not trusted just because
    we produced bundles ourselves.
    """
    return [validate_archive_name(name) for name in names]


def writestr_checked(zf: zipfile.ZipFile, name: str, data: Any, **kwargs: Any) -> str:
    """``ZipFile.writestr`` that refuses to write an unsafe member name.

    Validation happens *before* the write, so a rejected name leaves the archive
    untouched rather than producing a half-written hostile member.
    """
    safe = validate_archive_name(name)
    zf.writestr(safe, data, **kwargs)
    return safe


def write_checked(zf: zipfile.ZipFile, filename: str, arcname: str, **kwargs: Any) -> str:
    """``ZipFile.write`` counterpart of :func:`writestr_checked`."""
    safe = validate_archive_name(arcname)
    zf.write(filename, safe, **kwargs)
    return safe


def build_archive_bytes(
    files: Mapping[str, bytes],
    compression: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    """Build an in-memory ZIP from ``{name: bytes}``, validating every name.

    Deterministic member order (sorted) so two builds of the same content produce
    the same byte stream, which makes the manifest hashes reproducible.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name in sorted(files):
            writestr_checked(zf, name, files[name])
    return buf.getvalue()

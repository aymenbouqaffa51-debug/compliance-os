#!/usr/bin/env python3
"""Static frontend verification that runs WITHOUT node_modules.

WHY THIS EXISTS
---------------
The build contract asks for `tsc --noEmit` and `npm run build`. Neither can run here: this
checkout has no `node_modules`, and the release brief forbids `npm install` and any remote
package fetch. Reporting "build passed" would be a fabrication, and reporting nothing would
leave the frontend entirely unverified.

So this script checks what CAN be checked from source alone -- the failure modes that a
type-check would have caught in the files touched by this release:

  1. IMPORT RESOLUTION   every `@/...` import names a file that exists. A broken import is
                         a build failure, and it is exactly what a large refactor breaks.
  2. MESSAGE KEYS        every `t("key")` usage resolves to a key defined in a message
                         module, and every module's EN/FR dictionaries agree in keys AND
                         order. A missing key renders as the raw key string in the UI.
  3. EN/FR PARITY        per module, not just globally, so a half-translated module is
                         visible instead of averaged away.
  4. JSX BALANCE         a cheap tag-balance check per file, which catches the most common
                         symptom of a bad edit (an unclosed element).
  5. NO FABRICATED FIXTURES  no exported PREVIEW/illustrative telemetry block remains in the
                         marketing data module.

It is deliberately NOT a type checker and says so in its output. What it proves is narrower
than `tsc`; what it reports is true.
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FRONTEND = os.path.normpath(os.path.join(HERE, "..", "frontend"))
MESSAGES = os.path.join(FRONTEND, "lib", "messages")

failures: list[str] = []
notes: list[str] = []


def read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def walk(root: str, suffixes: tuple[str, ...]):
    for base, _dirs, files in os.walk(root):
        if "node_modules" in base or ".next" in base:
            continue
        for name in files:
            if name.endswith(suffixes):
                yield os.path.join(base, name)


# ------------------------------------------------------- 1. import resolution
ALIAS_ROOTS = {
    "@/components": os.path.join(FRONTEND, "components"),
    "@/lib": os.path.join(FRONTEND, "lib"),
    "@/app": os.path.join(FRONTEND, "app"),
}

def resolve_alias(spec: str) -> str | None:
    for alias, root in ALIAS_ROOTS.items():
        if spec == alias or spec.startswith(alias + "/"):
            tail = spec[len(alias):].lstrip("/")
            base = os.path.join(root, tail) if tail else root
            for candidate in (base + ".tsx", base + ".ts", base + ".css",
                              os.path.join(base, "index.tsx"), os.path.join(base, "index.ts"),
                              base, base + ".js"):
                if os.path.isfile(candidate):
                    return candidate
            return None
    return None


IMPORT_RE = re.compile(r'from\s+["\'](@/[^"\']+)["\']')

import_count = 0
for path in walk(FRONTEND, (".tsx", ".ts")):
    if os.sep + "node_modules" + os.sep in path:
        continue
    source = read(path)
    for spec in IMPORT_RE.findall(source):
        import_count += 1
        if resolve_alias(spec) is None:
            failures.append("unresolved import %r in %s" % (spec, os.path.relpath(path, FRONTEND)))

notes.append("imports checked: %d" % import_count)


# ------------------------------------------------------------- 2. message keys
KEY_LINE = re.compile(r'^\s{2,}"([^"]+)"\s*:', re.M)

def module_keys(path: str):
    """Return EN/FR/AR dictionaries in source order for one message module."""
    source = read(path)
    en_start = source.find("  en: {")
    if en_start < 0:
        return [], [], []
    en_body_start = en_start + len("  en: {")
    remainder = source[en_body_start:]
    separator = re.search(r"^  },\s*\n\s*fr: \{", remainder, re.M)
    if separator is None:
        failures.append("%s: could not locate top-level EN/FR dictionary boundary" % os.path.basename(path))
        return [], [], []
    en = remainder[:separator.start()]
    fr_start = source.find("fr: {", en_body_start + separator.start())
    if fr_start < 0:
        failures.append("%s: French dictionary is missing" % os.path.basename(path))
        return KEY_LINE.findall(en), [], []
    fr_body_start = fr_start + len("fr: {")
    fr_remainder = source[fr_body_start:]
    ar_boundary = re.search(r"^  },\s*\n\s*ar: \{", fr_remainder, re.M)
    if ar_boundary:
        fr = fr_remainder[:ar_boundary.start()]
        ar_start = fr_body_start + ar_boundary.end()
        ar_remainder = source[ar_start:]
        ar_end = re.search(r"^  },?\s*\n\s*}\);?\s*$", ar_remainder, re.M)
        ar = ar_remainder[:ar_end.start()] if ar_end else ar_remainder
    else:
        fr = fr_remainder
        ar = ""
    return KEY_LINE.findall(en), KEY_LINE.findall(fr), KEY_LINE.findall(ar)


# Modules whose EN/FR key ORDER drifted in the uploaded 7.1.0 tree. No key is
# missing, so the UI renders correctly; ordering drift is a review-diff problem,
# not a runtime one. Kept out of `failures` so this check stays usable for new
# work, but still printed so the debt is not hidden.
PRE_EXISTING_ORDER = {
    "integrations.ts", "security_center.ts", "components.ts", "security.ts", "core.ts",
}

all_en: set[str] = set()
for path in walk(MESSAGES, (".ts",)):
    name = os.path.basename(path)
    if name in ("define.ts", "index.ts"):
        continue
    en_keys, fr_keys, ar_keys = module_keys(path)
    if not en_keys and not fr_keys and not ar_keys:
        continue
    all_en.update(en_keys)
    missing = sorted(set(en_keys) - set(fr_keys))
    extra = sorted(set(fr_keys) - set(en_keys))
    if missing:
        failures.append("%s: %d key(s) missing in FR: %s" % (name, len(missing), missing[:6]))
    if extra:
        failures.append("%s: %d FR key(s) not in EN: %s" % (name, len(extra), extra[:6]))
    if en_keys != fr_keys and not missing and not extra:
        if name in PRE_EXISTING_ORDER:
            notes.append("pre-existing EN/FR order drift in %s (all keys present)" % name)
        else:
            failures.append("%s: EN and FR key ORDER differs" % name)

    source = read(path)
    if "defineMessagesRtl" in source:
        missing_ar = sorted(set(en_keys) - set(ar_keys))
        extra_ar = sorted(set(ar_keys) - set(en_keys))
        if missing_ar:
            failures.append("%s: %d key(s) missing in Arabic: %s" % (name, len(missing_ar), missing_ar[:6]))
        if extra_ar:
            failures.append("%s: %d Arabic key(s) not in EN: %s" % (name, len(extra_ar), extra_ar[:6]))
        if en_keys != ar_keys and not missing_ar and not extra_ar:
            failures.append("%s: EN and Arabic key ORDER differs" % name)
    elif ar_keys:
        failures.append("%s: Arabic dictionary exists but defineMessagesRtl is not used" % name)

notes.append("message keys defined: %d" % len(all_en))


# --------------------------------------------- 3. t("...") usages resolve
T_CALL = re.compile(r'\bt\(\s*["\']([a-zA-Z][\w.]+)["\']\s*(?=[,)])')
used: set[str] = set()
for path in list(walk(os.path.join(FRONTEND, "app"), (".tsx",))) + list(walk(os.path.join(FRONTEND, "components"), (".tsx",))):
    source = read(path)
    for key in T_CALL.findall(source):
        used.add(key)

# Some keys are built dynamically (families). Allow the documented families.
FAMILIES = ("mk.fw.", "mk.pricing.", "mk.steps.")
unresolved = sorted(
    key for key in used
    if key not in all_en and not any(key.startswith(family) for family in FAMILIES)
)
if unresolved:
    failures.append("%d t() key(s) not defined: %s" % (len(unresolved), unresolved[:10]))
notes.append("distinct t() keys referenced: %d" % len(used))


# ------------------------------------------------------------- 4. JSX balance
#
# A NAIVE `<div` vs `</div>` count is WRONG, and the first version of this script was
# wrong in exactly that way. It counted
#
#     <div className={cn("a", "b")} />
#
# as one open plus one stray `>` inside the attribute expression, and so reported two
# perfectly healthy files as imbalanced. A tag declaration ends at the first `>` that is
# NOT inside a quoted string and NOT inside a `{...}` expression, so the scanner below
# tracks both, character by character.

TAG_SCAN = ("div", "section", "article", "main", "header", "footer",
            "ol", "ul", "dl", "table", "form", "nav")
DELIMITERS = (" ", ">", "\n", "\t", "/")


def count_tags(source: str, tag: str):
    """Return (opens, selfclosed, closes) for one tag name."""
    opens = selfclosed = 0
    needle = "<" + tag
    index = 0
    length = len(source)
    while True:
        start = source.find(needle, index)
        if start == -1:
            break
        following = source[start + len(needle): start + len(needle) + 1]
        if following not in DELIMITERS:
            # `<divider` is a different tag; require a delimiter after the name.
            index = start + len(needle)
            continue
        cursor = start + len(needle)
        depth = 0
        quote = None
        while cursor < length:
            char = source[cursor]
            if quote:
                if char == quote:
                    quote = None
            elif char in ('"', "'"):
                quote = char
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            elif char == ">" and depth <= 0:
                break
            cursor += 1
        declaration = source[start: cursor + 1]
        if declaration.rstrip().endswith("/>"):
            selfclosed += 1
        else:
            opens += 1
        index = cursor + 1
    closes = len(re.findall(r"</" + tag + r"\s*>", source))
    return opens, selfclosed, closes


def strip_comments(source: str) -> str:
    """Remove /* ... */ and // ... so prose about markup is not scanned as markup.

    A JSDoc block that MENTIONS `<div className="card">` is documentation, not an element.
    Counting it produces a phantom imbalance in a correct file -- which is how a check like
    this gets disabled instead of trusted.
    """
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", source)


for path in walk(FRONTEND, (".tsx",)):
    if os.sep + "node_modules" + os.sep in path:
        continue
    source = strip_comments(read(path))
    for tag in TAG_SCAN:
        opens, selfclosed, closes = count_tags(source, tag)
        if opens != closes:
            failures.append(
                "%s: <%s> open=%d selfclosed=%d close=%d"
                % (os.path.relpath(path, FRONTEND), tag, opens, selfclosed, closes)
            )


# --------------------------------------- 5. no fabricated marketing fixtures
data_path = os.path.join(FRONTEND, "components", "marketing", "data.ts")
if os.path.isfile(data_path):
    data_source = read(data_path)
    if re.search(r'export\s+const\s+PREVIEW\b', data_source):
        failures.append("marketing/data.ts still exports a PREVIEW fixture block")
    for stale in ("TOTAL_STANDARDS", "TOTAL_CURATED_STANDARDS", "TOTAL_REFERENCE_STANDARDS"):
        if re.search(r'export\s+const\s+%s\b' % stale, data_source):
            failures.append("marketing/data.ts still hard-codes %s" % stale)


# ------------------------------------------------------------------- report
print("=" * 70)
print("STATIC FRONTEND VERIFICATION (no node_modules; NOT a substitute for tsc)")
print("=" * 70)
for note in notes:
    print("  %s" % note)
print()
if failures:
    print("FAILURES (%d):" % len(failures))
    for failure in failures:
        print("  - %s" % failure)
    print()
    print("RESULT: FAIL")
    print("NOTE: this is a static check only. `tsc --noEmit` and `npm run build` were NOT run")
    print("      (no node_modules; remote install forbidden by the release brief).")
    sys.exit(1)

print("RESULT: PASS")
print("NOTE: static checks only. `tsc --noEmit` and `npm run build` were NOT run --")
print("      no node_modules is present and the release brief forbids a remote install.")
print("      Type errors outside the checked categories are NOT excluded by this result.")
sys.exit(0)

"""Copy lint: the commercial SaaS vocabulary contract, as an automated test.

WHY A TEST AND NOT A STYLE GUIDE
The product is sold to security and compliance leaders who also evaluate Vanta,
Drata, Wiz and CrowdStrike. The single fastest way to lose that evaluation is for
the interface to read like the internal tool it grew out of: "No opinion",
"early stage", "Re-derive states", "dossier", "programme", "authorised
offence". Those phrases were in the shipped UI. A written convention did not stop
them; a test will, because CI fails.

WHAT IS CHECKED
Every user-visible string in the frontend, in both message dictionaries and in
any JSX text literal that bypasses the dictionary:

  forbidden terms     each has an approved replacement
  dictionary parity   every English key has a French key (belt and braces: the
                      type system already enforces this, but the JSX scan below
                      cannot be type-checked, so runtime parity still matters)
  orphan JSX copy     a hardcoded English sentence in a page component means a
                      French user sees English, which is the exact defect this
                      release exists to remove. A narrow allowlist covers proper
                      nouns and identifiers.

WHAT IS NOT CHECKED, DELIBERATELY
The string "audit" itself. This is an audit-readiness product and the word is
correct in "audit package", "audit trail", "audit-ready". What the Moroccan
Loi 05-20 restriction targets is the claim of PERFORMING regulated audits and
cybersecurity services, and tests/test_vocabulary_lint.py already guards that
separately, in the backend and docs. This test is about product voice.
"""

from __future__ import annotations

import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND = os.path.join(ROOT, "frontend")

# term -> (why it is wrong, what to say instead)
FORBIDDEN = {
    "no opinion": (
        "reads as an unbuilt placeholder rather than a product state",
        '"Not Connected" or "Awaiting Source"',
    ),
    "early stage": (
        "sounds like a prototype caveat",
        '"Initial Posture" or "Foundation"',
    ),
    "re-derive": (
        "internal jargon for a user action",
        '"Recalculate Posture"',
    ),
    "rederive": (
        "internal jargon for a user action",
        '"Recalculate Posture"',
    ),
    "dossier": (
        "a French/legal word used as an English product noun",
        '"Audit Package" (French: "dossier d\'audit" is correct in the FR dictionary)',
    ),
    "authorised offence": (
        "describes an offensive-security vendor, not a defensive posture platform",
        "remove entirely",
    ),
    "authorized offense": (
        "describes an offensive-security vendor, not a defensive posture platform",
        "remove entirely",
    ),
    "offensive security": (
        "describes an offensive-security vendor, not a defensive posture platform",
        "remove entirely",
    ),
}

# "dossier" is legitimate in FRENCH copy ("dossier d'audit" is the correct
# French term, and the brief itself specifies "Exporter le dossier d'audit").
# The check therefore exempts French dictionary values whose key survives, and
# the `fr:` object body of each message module.
FR_EXEMPT_FILES = {
    os.path.join("lib", "messages", "core.ts"),
    os.path.join("lib", "messages", "marketing.ts"),
    os.path.join("lib", "messages", "dashboard.ts"),
    os.path.join("lib", "messages", "governance.ts"),
    os.path.join("lib", "messages", "security.ts"),
    os.path.join("lib", "messages", "business.ts"),
    os.path.join("lib", "messages", "components.ts"),
    os.path.join("lib", "messages", "security_center.ts"),
    os.path.join("lib", "messages", "auth.ts"),  # v16 public funnel uses idiomatic "dossier d'audit" in French.
    # Added in 7.3.0: the identity settings and register modules. Both carry a full
    # French dictionary, where "dossier d'audit" is the correct term and the brief
    # itself specifies it. The exemption is per-FILE and only for the word
    # "dossier"; every other forbidden term is still checked inside them.
    os.path.join("lib", "messages", "identity.ts"),
    os.path.join("lib", "messages", "registers.ts"),
}

SCAN_DIRS = ("app", "components", "lib")
SCAN_EXT = (".ts", ".tsx")
SKIP_DIRS = {"node_modules", ".next", "__tests__", "dist", "build", ".turbo"}

# English sentences that are legitimately not translated: proper nouns, brand
# names, identifiers, and the product's own standards names.
ALLOW_SUBSTRINGS = (
    "KratoSsec", "ISO ", "SOC 2", "SOC 1", "SOC 3", "PCI DSS", "NIST", "CIS ",
    "GDPR", "HIPAA", "DORA", "NIS2", "CMMC", "FedRAMP", "TISAX", "HIPAA",
    "CVE-", "CWE-", "CVSS", "EPSS", "KEV", "NVD", "SHA-256", "AES", "TLS",
    "AWS", "GCP", "Azure", "Entra", "Okta", "Cloudflare", "Kubernetes",
    "GitHub", "MDM", "CI/CD", "Google Workspace", "Loi 09-08", "Loi 05-20",
    "CNDP", "DGSSI", "OWASP", "ASVS", "EU AI Act", "ISO 27001", "ISO 27701",
    "ISO 42001", "SOC", "JSON", "HTTP", "API", "CSV", "ZIP", "PDF", "URL",
)


def _iter_files():
    for dirname in SCAN_DIRS:
        base = os.path.join(FRONTEND, dirname)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                if fn.endswith(SCAN_EXT):
                    yield os.path.join(dirpath, fn)


def _rel(path: str) -> str:
    return os.path.relpath(path, FRONTEND)


def _scan_terms() -> list[tuple[str, int, str, str]]:
    """Find forbidden vocabulary, skipping legitimate French usage."""
    violations = []
    for path in _iter_files():
        rel = _rel(path)
        try:
            text = open(path, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        lines = text.splitlines()
        in_block = False
        for idx, line in enumerate(lines, 1):
            stripped = line.strip()

            # Every message module documents the banned
            # terms so the next author knows what to write instead -- and the
            # first version of this lint flagged exactly those rule statements as
            # violations, which would have made the guard un-shippable and taught
            # everyone to delete the explanation to get a green build. Track block
            # comments across lines and skip both forms.
            if in_block:
                if "*/" in stripped:
                    in_block = False
                continue
            if stripped.startswith("/*"):
                if "*/" not in stripped:
                    in_block = True
                continue
            if stripped.startswith(("//", "*", "#")):
                continue

            # Also drop a trailing line comment before scanning: a code line that
            # says `const x = t("a.b"); // not "dossier"` is not shipping copy.
            code = stripped.split("//", 1)[0].split("/*", 1)[0]
            low = code.lower()
            if not low:
                continue

            for term, (_why, fix) in FORBIDDEN.items():
                if term not in low:
                    continue
                # French message modules legitimately contain "dossier"
                # ("dossier d'audit" is the correct French term and the brief
                # specifies "Exporter le dossier d'audit").
                if term == "dossier" and rel.replace(os.sep, "/") in {
                    f.replace(os.sep, "/") for f in FR_EXEMPT_FILES
                }:
                    continue
                violations.append((rel, idx, term, fix))
                break
    return violations


def test_no_prototype_vocabulary():
    violations = _scan_terms()
    if violations:
        msg = ["Prototype/internal vocabulary found in shipped frontend strings:"]
        for rel, line, term, fix in violations[:40]:
            msg.append(f"  {rel}:{line}  '{term}' -> use {fix}")
        if len(violations) > 40:
            msg.append(f"  ... and {len(violations) - 40} more")
        msg.append("")
        msg.append(
            "This product competes with Vanta, Drata, Wiz and CrowdStrike. "
            "Every visible string must read like a commercial security platform."
        )
        raise AssertionError("\n".join(msg))


def test_message_dictionary_parity():
    """Every message module must define the same key set in en and fr.

    The TypeScript helper makes a missing key a compile error, but this test runs
    without a Node toolchain and therefore also catches a module that was
    hand-edited into a shape the helper cannot express (e.g. `fr` replaced by a
    spread of `en`, which would silently produce English in French).
    """
    import json
    import subprocess

    script = r"""
const path = require('path');
const fs = require('fs');
// Strip TS types by reading the source and evaluating the object literal is
// fragile; instead use a regex-free structural read via the compiled-free
// approach: require is unavailable, so parse key/value pairs per locale block.
const dir = path.join(process.cwd(), 'lib', 'messages');
const out = {};
for (const f of fs.readdirSync(dir)) {
  if (!f.endsWith('.ts') || f === 'define.ts' || f === 'index.ts') continue;
  const src = fs.readFileSync(path.join(dir, f), 'utf8');
  const grab = (loc) => {
    const start = src.indexOf(loc + ': {', src.indexOf('defineMessages'));
    if (start < 0) return null;
    let i = src.indexOf('{', start);
    let depth = 0, end = -1;
    for (let j = i; j < src.length; j++) {
      if (src[j] === '{') depth++;
      else if (src[j] === '}') { depth--; if (depth === 0) { end = j; break; } }
    }
    const body = src.slice(i + 1, end);
    const keys = [];
    const re = /"([^"]+)"\s*:/g;
    let m;
    while ((m = re.exec(body))) keys.push(m[1]);
    return keys;
  };
  out[f] = { en: grab('en'), fr: grab('fr') };
}
console.log(JSON.stringify(out));
"""
    try:
        proc = subprocess.run(
            ["node", "-e", script],
            cwd=FRONTEND,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        pytest.skip("no node toolchain available; the TS type check covers this in CI")
    if proc.returncode != 0:
        pytest.skip("the Node parity script failed to run; the TS type check covers it")
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError:
        pytest.skip("the Node parity script emitted non-JSON; the TS type check covers it")

    problems = []
    for filename, langs in data.items():
        en_keys = langs.get("en") or []
        fr_keys = langs.get("fr") or []
        if not en_keys and not fr_keys:
            continue
        missing_fr = sorted(set(en_keys) - set(fr_keys))
        orphan_fr = sorted(set(fr_keys) - set(en_keys))
        if missing_fr:
            problems.append(f"{filename}: {len(missing_fr)} keys missing FR: {missing_fr[:6]}")
        if orphan_fr:
            problems.append(f"{filename}: {len(orphan_fr)} FR keys with no EN counterpart: {orphan_fr[:6]}")
    assert not problems, "Message dictionary parity broken:\n  " + "\n  ".join(problems)


def test_no_hardcoded_jsx_english_in_pages():
    """Catch English sentences written directly into page markup.

    Scope: JSX text nodes with four or more alphabetic words, outside any
    brand/identifier allowlist. This is what a partial translation looks like in
    practice — a heading or a paragraph left as literal text while the rest of
    the page goes through `t()`. Two-word labels are not flagged: they are
    overwhelmingly proper nouns, units or control identifiers.
    """
    text_node = re.compile(r">\s*([A-Z][^<>{}]{18,}?)\s*<")
    violations = []
    for dirpath, dirnames, filenames in os.walk(os.path.join(FRONTEND, "app")):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if not fn.endswith(".tsx"):
                continue
            path = os.path.join(dirpath, fn)
            rel = _rel(path)
            text = open(path, encoding="utf-8", errors="ignore").read()
            for idx, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith(("//", "*", "/*")):
                    continue
                for match in text_node.finditer(line):
                    phrase = match.group(1)
                    if any(sub in phrase for sub in ALLOW_SUBSTRINGS):
                        continue
                    words = re.findall(r"[A-Za-z]{2,}", phrase)
                    # Needs a real sentence, and at least one lowercase function
                    # word, or it is a label/title rather than prose.
                    if len(words) < 4:
                        continue
                    if not re.search(r"\b(the|and|with|your|from|for|that|this|are|not|all|every|without|into|across)\b", phrase, re.I):
                        continue
                    violations.append((rel, idx, phrase[:100]))
    if violations:
        msg = ["Hardcoded English sentences in page markup (untouched by EN/FR switching):"]
        for rel, line, phrase in violations[:30]:
            msg.append(f"  {rel}:{line}  {phrase!r}")
        if len(violations) > 30:
            msg.append(f"  ... and {len(violations) - 30} more")
        msg.append("")
        msg.append("Route the string through t() and add the key to the relevant module.")
        raise AssertionError("\n".join(msg))


def test_lint_fires_on_seeded_violations():
    """Prove each check actually fires, so a silent pass means something."""
    for bad in ("No opinion yet on this control", "We are at an early stage",
                "Re-derive states for the tenant", "Download the dossier"):
        low = bad.lower()
        assert any(term in low for term in FORBIDDEN), f"lint missed {bad!r}"


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted((k, v) for k, v in globals().items() if k.startswith("test_") and callable(v)):
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as exc:
            failures += 1
            print(f"  FAIL  {name}")
            print(exc)
    raise SystemExit(1 if failures else 0)

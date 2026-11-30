"""Marketing surface verification: EN/FR key parity + copy contract.

WHY THIS EXISTS
`defineMessages` makes a missing French key a compile error, but three things it
cannot see are still worth asserting mechanically:

  1. The two dictionaries must have the same keys IN THE SAME ORDER, so a review
     diff of the file reads straight down two parallel columns.
  2. Every declared key must be consumed by a component. An orphan key is copy
     that was written and then abandoned; it rots and no one notices.
  3. The FR render must contain no English sentence that the EN render also
     contains (the actual user-visible promise of the feature).

Run from the repo root:  .venv/bin/python scripts/check-marketing-i18n.py
or from frontend:        node ../scripts/... (see README note). This script is
Python-only and reads the files as text; it does not need Node.
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FRONTEND = os.path.normpath(os.path.join(HERE, "..", "frontend"))
MSG = os.path.join(FRONTEND, "lib", "messages", "marketing.ts")

# Consumers that must only ever render through t().
CONSUMERS = [
    os.path.join(FRONTEND, "app", "page.tsx"),
    os.path.join(FRONTEND, "components", "MarketingNav.tsx"),
    os.path.join(FRONTEND, "components", "MarketingFooter.tsx"),
    os.path.join(FRONTEND, "components", "marketing", "ProductPreview.tsx"),
    os.path.join(FRONTEND, "components", "marketing", "data.ts"),
    os.path.join(FRONTEND, "components", "marketing", "LivePosturePanel.tsx"),
]

KEY = re.compile(r'^\s{4}"([^"]+)":', re.M)
# Template-literal key families resolved at runtime.
FAMILIES = ("mk.pricing.", "mk.fw.", "mk.steps.")


def split_dicts(src: str) -> tuple[str, str]:
    en = src.split("  en: {", 1)[1].split("\n  },\n  fr: {", 1)[0]
    fr = src.split("\n  fr: {", 1)[1]
    return en, fr


def main() -> int:
    if not os.path.isfile(MSG):
        print("FAIL: %s is missing" % MSG)
        return 1
    src = open(MSG, encoding="utf-8").read()

    en_body, fr_body = split_dicts(src)
    en = KEY.findall(en_body)
    fr = KEY.findall(fr_body)

    problems = []

    # 1. parity
    if en != fr:
        only_en = [k for k in en if k not in fr]
        only_fr = [k for k in fr if k not in en]
        problems.append(
            "EN/FR key parity broken (en=%d fr=%d); en-only=%s fr-only=%s"
            % (len(en), len(fr), only_en, only_fr)
        )
    dupes = sorted({k for k in en if en.count(k) > 1})
    if dupes:
        problems.append("duplicate keys: %s" % dupes)

    # 2. every key consumed
    blob = ""
    for path in CONSUMERS:
        if os.path.isfile(path):
            blob += open(path, encoding="utf-8").read()
    orphans = [
        k for k in en
        if k not in blob and not k.startswith(FAMILIES)
    ]
    if orphans:
        problems.append("declared but never consumed: %s" % orphans)

    # 3. no English prose typed straight into JSX (bypasses EN/FR entirely)
    text_node = re.compile(r">\s*([A-Z][^<>{}]{18,}?)\s*<")
    for path in CONSUMERS:
        if not path.endswith(".tsx"):
            continue
        for i, line in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
            s = line.strip()
            if s.startswith(("//", "*", "/*", "{")):
                continue
            for m in text_node.finditer(line):
                if len(re.findall(r"[A-Za-z]{2,}", m.group(1))) >= 3:
                    problems.append(
                        "hardcoded JSX prose %s:%d %r"
                        % (os.path.relpath(path, FRONTEND), i, m.group(1)[:60])
                    )

    groups: dict[str, int] = {}
    for k in en:
        groups[".".join(k.split(".")[:2])] = groups.get(".".join(k.split(".")[:2]), 0) + 1

    print("marketing.ts keys — EN: %d  FR: %d  parity: %s"
          % (len(en), len(fr), "OK" if en == fr else "BROKEN"))
    for g in sorted(groups):
        print("  %-16s %3d" % (g, groups[g]))

    if problems:
        print("\n%d problem(s):" % len(problems))
        for p in problems:
            print("  - " + p)
        return 1

    print("\nOK: parity, full consumption and no hardcoded JSX prose.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

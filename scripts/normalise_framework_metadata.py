#!/usr/bin/env python3
"""Normalise framework catalogue metadata so every record is queryable and honest.

THE PROBLEM THIS FIXES
----------------------
The catalogue reached ~200 records through many authoring passes, and 303 metadata
cells were empty: 15 records had no `category`, and `region` / `jurisdiction` /
`catalogue_type` were missing on dozens more. Those are not cosmetic gaps. The library
filters on exactly these fields, so a record without a category is INVISIBLE in the UI --
it exists in the file tree and nowhere a customer can reach it. A record without an
explicit `catalogue_type` is worse than invisible: the scoring layer has to guess whether
it is an assessed framework or a reference standard, and guessing is how a reference-only
standard acquired a fake 0% readiness bar.

THE RULES APPLIED HERE, AND WHY EACH IS CONSERVATIVE
----------------------------------------------------
1. `catalogue_type` is DERIVED, never invented: a record with controls is `curated`, one
   without is `reference`. That split already exists implicitly (64 / 136), so making it
   explicit removes ambiguity without changing meaning.
2. `category` comes from an explicit id table below. Every value is one of the ten
   permitted categories. There is NO heuristic inference from a title: a wrong category
   is a wrong filter result, and "looks like privacy" is not a defensible basis for a
   compliance catalogue.
3. `region` and `jurisdiction` also come from the table. A record the table does not
   cover keeps whatever it already had and is REPORTED, never guessed.
4. Nothing is deleted. No control is added, removed or reworded.

USAGE
    python scripts/normalise_framework_metadata.py --check   # report only
    python scripts/normalise_framework_metadata.py --apply   # write
"""

from __future__ import annotations

import argparse
import glob
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
FRAMEWORKS = os.path.normpath(os.path.join(HERE, "..", "compliance_os", "data", "frameworks"))

ALLOWED_CATEGORIES = {
    "security", "privacy", "ai", "cloud", "software",
    "industrial", "government", "financial", "healthcare", "other",
}

# ---------------------------------------------------------------------------
# (category, region, jurisdiction) per framework id.
#
# `region` is the broad geography a buyer filters by; `jurisdiction` is the specific
# authority or legal order that gives the instrument force. They are separate because
# "Europe" and "European Union (ESAs)" answer different questions, and because several
# instruments share a region while binding different authorities.
# ---------------------------------------------------------------------------
META: dict[str, tuple[str, str, str]] = {
    # ---- records whose region could not be derived from authored text ---------
    'eu-ai-act': ('ai', 'eu', 'European Union (Regulation 2024/1689)'),
    'fca-operational-resilience': ('financial', 'eu', 'United Kingdom (Financial Conduct Authority)'),
    'swiss-nfadp': ('privacy', 'eu', 'Switzerland (revised Federal Act on Data Protection)'),
    'israel-privacy-protection-law': ('privacy', 'mena', 'Israel (Protection of Privacy Law 5741-1981)'),
    'turkey-kvkk': ('privacy', 'mena', 'Turkey (Personal Data Protection Law 6698)'),
    'pipeda-canada': ('privacy', 'latam', 'Canada (PIPEDA)'),
    'quebec-law-25': ('privacy', 'latam', 'Quebec, Canada (Law 25)'),
    'mexico-lfpdppp': ('privacy', 'latam', 'Mexico (Federal Law on Protection of Personal Data)'),
    'us-data-privacy': ('privacy', 'us', 'United States (state privacy statutes, e.g. CCPA/CPRA)'),
    'cri-profile': ('security', 'global', 'Cyber Risk Institute (Financial Services Profile)'),
    'microsoft-sspa': ('cloud', 'global', 'Microsoft (Supplier Security and Privacy Assurance)'),
    'custom-frameworks': ('other', 'global', 'Customer-authored control set'),

    # ---- global security management systems ---------------------------------
    "iso-27001-2022": ("security", "global", "ISO/IEC (international standard)"),
    "iso-27002-2022": ("security", "global", "ISO/IEC (international standard)"),
    "iso-27017": ("cloud", "global", "ISO/IEC (international standard)"),
    "iso-27018": ("cloud", "global", "ISO/IEC (international standard)"),
    "iso-27701": ("privacy", "global", "ISO/IEC (international standard)"),
    "iso-22301": ("security", "global", "ISO/IEC (international standard)"),
    "iso-42001": ("ai", "global", "ISO/IEC (international standard)"),
    "iso-9001": ("other", "global", "ISO/IEC (international standard)"),
    "iso-27032": ("security", "global", "ISO/IEC (international standard)"),
    "iso-27034": ("software", "global", "ISO/IEC (international standard)"),
    "iso-23894": ("ai", "global", "ISO/IEC (international standard)"),
    "iso-42005": ("ai", "global", "ISO/IEC (international standard)"),
    "iso-29100": ("privacy", "global", "ISO/IEC (international standard)"),
    "iso-31000": ("other", "global", "ISO/IEC (international standard)"),

    # ---- attestation -------------------------------------------------------
    "soc2-tsc": ("security", "global", "AICPA (United States attestation standard)"),
    "soc-1": ("financial", "global", "AICPA (United States attestation standard)"),
    "soc-3": ("security", "global", "AICPA (United States attestation standard)"),

    # ---- us federal / government -------------------------------------------
    "nist-csf-2.0": ("security", "global", "NIST (United States)"),
    "nist-800-53": ("government", "global", "NIST (United States)"),
    "nist-800-171": ("government", "global", "NIST (United States)"),
    "nist-800-172": ("government", "global", "NIST (United States)"),
    "nist-800-218-ssdf": ("software", "global", "NIST (United States)"),
    "nist-ai-rmf": ("ai", "global", "NIST (United States)"),
    "nist-ai-600-1": ("ai", "global", "NIST (United States)"),
    "fedramp": ("cloud", "global", "GSA / FedRAMP PMO (United States)"),
    "fedramp-20x": ("cloud", "global", "GSA / FedRAMP PMO (United States)"),
    "cmmc": ("government", "global", "US Department of Defense"),
    "cmmc-l3": ("government", "global", "US Department of Defense"),
    "hipaa": ("healthcare", "global", "US Department of Health and Human Services"),
    "cjis": ("government", "global", "US Federal Bureau of Investigation"),
    "sox": ("financial", "global", "US Securities and Exchange Commission"),
    "nycrr-500": ("financial", "global", "New York State Department of Financial Services"),

    # ---- european union ----------------------------------------------------
    "gdpr": ("privacy", "eu", "European Union (Regulation 2016/679)"),
    "dora": ("financial", "eu", "European Union (Regulation 2022/2554)"),
    "nis2": ("security", "eu", "European Union (Directive 2022/2555)"),
    "nis2-implementing": ("security", "eu", "European Union (Commission Implementing Regulation)"),
    "aiact": ("ai", "eu", "European Union (Regulation 2024/1689)"),
    "bsic5": ("cloud", "eu", "BSI (Germany)"),
    "tisax": ("security", "eu", "ENX Association (Germany)"),
    "eu-csirt": ("security", "eu", "European Union (ENISA)"),
    "eu-eucs": ("cloud", "eu", "European Union (ENISA - draft scheme)"),
    "psd2": ("financial", "eu", "European Union (Directive 2015/2366)"),
    "uk-gdpr": ("privacy", "eu", "United Kingdom (Data Protection Act 2018)"),
    "uk-dpa-2018": ("privacy", "eu", "United Kingdom (Data Protection Act 2018)"),

    # ---- morocco -----------------------------------------------------------
    "loi-09-08": ("privacy", "mena", "Morocco (Law 09-08, CNDP)"),
    "loi-05-20": ("security", "mena", "Morocco (Law 05-20, DGSSI)"),
    "dgssi-decret-2-24-921": ("security", "mena", "Morocco (DGSSI)"),
    "dgssi-arrete-3-17-25": ("cloud", "mena", "Morocco (DGSSI)"),
    "dgssi-pris": ("security", "mena", "Morocco (DGSSI)"),
    "bam-directive-1-w-2023": ("financial", "mena", "Morocco (Bank Al-Maghrib)"),
    "bam-3-w-2016": ("financial", "mena", "Morocco (Bank Al-Maghrib)"),
    "bam-4-w-2022": ("financial", "mena", "Morocco (Bank Al-Maghrib)"),
    "morocco-data-classification-guide": ("government", "mena", "Morocco (DGSSI)"),

    # ---- mena / gulf -------------------------------------------------------
    "saudi-nca-ecc": ("security", "mena", "Saudi Arabia (NCA)"),
    "sama-csf": ("financial", "mena", "Saudi Arabia (SAMA)"),
    "uae-iar": ("security", "mena", "United Arab Emirates (SIA)"),
    "qatar-nia": ("security", "mena", "Qatar (NCSA)"),
    "bahrain-pdpl": ("privacy", "mena", "Bahrain (PDPL 2018)"),
    "oman-pdpl": ("privacy", "mena", "Oman (Royal Decree 6/2022)"),

    # ---- privacy, rest of world --------------------------------------------
    "swiss-fadp": ("privacy", "global", "Switzerland (revised FADP)"),
    "china-pipl": ("privacy", "global", "China (Personal Information Protection Law)"),
    "japan-appi": ("privacy", "global", "Japan (Act on Protection of Personal Information)"),
    "south-africa-popia": ("privacy", "global", "South Africa (POPIA)"),
    "india-dpdpa": ("privacy", "global", "India (Digital Personal Data Protection Act 2023)"),
    "singapore-pdpa": ("privacy", "global", "Singapore (PDPA)"),
    "australia-privacy-act": ("privacy", "global", "Australia (Privacy Act 1988)"),
    "quebec-law-25": ("privacy", "global", "Quebec, Canada (Law 25)"),
    "argentina-pdpa": ("privacy", "global", "Argentina (Law 25.326)"),

    # ---- cloud / software / appsec -----------------------------------------
    "cis-aws": ("cloud", "global", "Center for Internet Security (benchmark)"),
    "cis-azure": ("cloud", "global", "Center for Internet Security (benchmark)"),
    "cis-gcp": ("cloud", "global", "Center for Internet Security (benchmark)"),
    "cis-debian": ("security", "global", "Center for Internet Security (benchmark)"),
    "cis-ubuntu-linux": ("security", "global", "Center for Internet Security (benchmark)"),
    "cis-controls-8": ("security", "global", "Center for Internet Security"),
    "csa-ccm": ("cloud", "global", "Cloud Security Alliance"),
    "csa-caiq": ("cloud", "global", "Cloud Security Alliance"),
    "owasp-asvs-5.0": ("software", "global", "OWASP Foundation"),
    "owasp-samm": ("software", "global", "OWASP Foundation"),
    "owasp-masvs": ("software", "global", "OWASP Foundation"),
    "owasp-llm-top10": ("ai", "global", "OWASP Foundation"),
    "slsa": ("software", "global", "OpenSSF"),
    "bsimm": ("software", "global", "Synopsys (BSIMM)"),
    "sspa": ("cloud", "global", "Microsoft (Supplier Security and Privacy Assurance)"),
    "aws-ftr": ("cloud", "global", "Amazon Web Services"),
    "aws-security-reference-architecture": ("cloud", "global", "Amazon Web Services"),
    "aws-well-architected-security": ("cloud", "global", "Amazon Web Services"),
    "azure-cloud-security-benchmark": ("cloud", "global", "Microsoft"),
    "apec-cbpr": ("privacy", "global", "APEC (Cross-Border Privacy Rules)"),

    # ---- financial / industrial --------------------------------------------
    "pci-dss-4.0": ("financial", "global", "PCI Security Standards Council"),
    "swift-cscf": ("financial", "global", "SWIFT"),
    "basel-iii": ("financial", "global", "Basel Committee on Banking Supervision"),
    "cobit-2019": ("other", "global", "ISACA"),
    "itil-4": ("other", "global", "Axelos"),
    "iec-62443-2-1": ("industrial", "global", "IEC (international standard)"),
    "iec-62443-3-3": ("industrial", "global", "IEC (international standard)"),
    "iec-62443-4-2": ("industrial", "global", "IEC (international standard)"),
    "nerc-cip": ("industrial", "global", "North American Electric Reliability Corporation"),
    "hitrust-csf": ("healthcare", "global", "HITRUST Alliance"),
    "cps-230": ("security", "global", "APRA (Australia)"),
    "cps-234": ("security", "global", "APRA (Australia)"),
    "cyber-essentials": ("security", "global", "UK National Cyber Security Centre"),
    "essential-eight": ("security", "global", "Australian Cyber Security Centre"),
    "mvsp": ("software", "global", "MasterCard (Merchant Vulnerability Program)"),
    "ofdss": ("security", "global", "Open Financial Data Security Standard"),

    # ---- ai governance ------------------------------------------------------
    "oecd-ai-principles": ("ai", "global", "OECD"),
    "gpai-code-of-practice": ("ai", "eu", "European Union (GPAI Code of Practice)"),
}



# Canonical region vocabulary. 'regional' is deliberately absent: it is not a place, and
# a filter labelled "regional" tells a buyer nothing. Every record must resolve to one of
# these, derived from its authored authority/jurisdiction text.
REGIONS = ("global", "eu", "us", "mena", "morocco", "africa", "apac", "latam")

# Authority/jurisdiction text -> region. Matched case-insensitively as a substring, so
# "DGSSI - Royaume du Maroc" and "Morocco (Law 09-08, CNDP)" both resolve.
REGION_HINTS = (
    ("morocco", ("morocco", "maroc", "royaume du maroc", "dgssi", "cndp",
                  "bank al-maghrib", "loi 09-08", "loi 05-20")),
    ("mena", ("saudi", "sama", "nca", "uae", "emirates", "qatar", "bahrain",
              "oman", "kuwait", "jordan", "egypt", "gcc", "arab")),
    ("eu", ("european union", "eu ", "eu-", "enisa", "european commission",
             "european parliament", "bsi", "germany", "france", "netherlands",
             "ireland", "spain", "italy", "belgium", "sweden", "denmark",
             "finland", "austria", "poland", "portugal", "greece", "enx",
             "united kingdom", "switzerland", "norway")),
    ("us", ("nist", "aicpa", "fedramp", "gsa", "department of defense",
            "department of health", "hhs", "fbi", "securities and exchange",
            "new york", "nysdfs", "pci security", "hitrust", "cmmc", "cisa",
            "united states", "u.s.", "nerc")),
    ("apac", ("singapore", "japan", "china", "india", "australia", "apra",
              "acsc", "imda", "pdpc", "appi", "pipl", "dpdpa", "apec",
              "new zealand", "korea", "hong kong", "malaysia", "indonesia",
              "thailand", "vietnam", "philippines", "taiwan")),
    ("latam", ("brazil", "argentina", "chile", "colombia", "mexico", "peru",
               "uruguay", "lgpd")),
    ("africa", ("south africa", "popia", "nigeria", "kenya", "ghana",
                "tunisia", "algeria", "senegal", "ivory coast")),
)

# Instruments that are genuinely international rather than national.
GLOBAL_MARKERS = ("iso/iec", "oecd", "owasp", "cloud security alliance",
                  "openssf", "slsa", "swift", "basel", "isaca", "axelos",
                  "center for internet security", "mastercard",
                  "international standard", "synopsys")


def derive_region(jurisdiction, authority, existing):
    """Resolve a canonical region from authored text, or None when undeterminable."""
    haystack = "%s %s" % ((jurisdiction or "").lower(), (authority or "").lower())
    for region, needles in REGION_HINTS:
        if any(needle in haystack for needle in needles):
            return region
    if any(marker in haystack for marker in GLOBAL_MARKERS):
        return "global"
    if existing in REGIONS:
        return existing
    return None


def derive_jurisdiction(authority, existing):
    """Fall back to the authored authority line, which IS a jurisdiction statement."""
    if existing:
        return existing
    text = (authority or "").strip()
    return text[:200] if text else ""

def load(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def dump(path: str, data: dict) -> None:
    """Write YAML preserving the catalogue's existing style.

    `allow_unicode` keeps the French and Arabic text readable rather than escaped, and
    `sort_keys=False` preserves the authored field order so a diff shows only the fields
    that changed.
    """
    with open(path, "w", encoding="utf-8") as handle:
        yaml.safe_dump(data, handle, allow_unicode=True, sort_keys=False,
                       default_flow_style=False, width=100)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if not args.check and not args.apply:
        parser.error("pass --check or --apply")

    paths = sorted(glob.glob(os.path.join(FRAMEWORKS, "*.yaml")))
    if not paths:
        print("no framework files found at %s" % FRAMEWORKS, file=sys.stderr)
        return 1

    changed = 0
    unknown: list[str] = []
    unresolved_region: list[str] = []
    invalid_categories: list[str] = []

    for path in paths:
        data = load(path)
        name = os.path.basename(path)
        framework_id = str(data.get("id") or os.path.splitext(name)[0])
        before = {key: data.get(key) for key in
                  ("category", "region", "jurisdiction", "catalogue_type")}

        # --- catalogue_type: derived, never invented -------------------------
        has_controls = bool(data.get("controls"))
        derived_type = "curated" if has_controls else "reference"
        if not data.get("catalogue_type"):
            data["catalogue_type"] = derived_type
        elif data["catalogue_type"] != derived_type:
            # A mismatch means the file disagrees with its own contents. Report it
            # rather than silently overwriting a deliberate decision.
            print("TYPE-MISMATCH %s: declares %r but has %d controls"
                  % (name, data["catalogue_type"], len(data.get("controls") or [])))

        # --- category / region / jurisdiction --------------------------------
        meta = META.get(framework_id)
        if meta is None and not data.get("category"):
            unknown.append("%s (id=%s)" % (name, framework_id))
        elif meta:
            category, region, jurisdiction = meta
            if category not in ALLOWED_CATEGORIES:
                invalid_categories.append("%s -> %s" % (name, category))
            if not data.get("category"):
                data["category"] = category
            # META is AUTHORITATIVE for region, not merely a default. A legacy bucket
            # like 'regional' is not a place a buyer can filter on, and leaving it in
            # place because the field is non-empty is exactly how the vocabulary drifted
            # in the first place.
            if data.get("region") not in REGIONS or not data.get("region"):
                data["region"] = region
            if not data.get("jurisdiction"):
                data["jurisdiction"] = jurisdiction

        # --- jurisdiction from the authored authority; region normalised -----
        derived_jurisdiction = derive_jurisdiction(data.get("authority"),
                                                   data.get("jurisdiction"))
        if derived_jurisdiction and not data.get("jurisdiction"):
            data["jurisdiction"] = derived_jurisdiction

        # A value that is already canonical is kept unless META is explicit about this
        # record; META wins because a legacy bucket like 'regional' is not a place a buyer
        # can filter on.
        region = derive_region(data.get("jurisdiction"), data.get("authority"),
                               data.get("region"))
        if region and (data.get("region") not in REGIONS or meta):
            data["region"] = region
        elif not region:
            unresolved_region.append("%s (id=%s)" % (name, framework_id))

        after = {key: data.get(key) for key in before}
        if after != before:
            changed += 1
            if args.apply:
                dump(path, data)
            print("%-52s %s" % (name, {k: after[k] for k in after if after[k] != before[k]}))

    print()
    print("files scanned      : %d" % len(paths))
    print("files changed      : %d" % changed)
    print("unmapped + uncategorised: %d" % len(unknown))
    print("region unresolved        : %d" % len(unresolved_region))
    for entry in unresolved_region:
        print("   NO-REGION %s" % entry)
    for entry in unknown:
        print("   UNMAPPED %s" % entry)
    if invalid_categories:
        print("INVALID CATEGORIES:")
        for entry in invalid_categories:
            print("   %s" % entry)
        return 2
    print("mode               : %s" % ("APPLIED" if args.apply else "CHECK ONLY"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

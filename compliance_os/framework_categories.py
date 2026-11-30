"""The one vocabulary a framework's ``category`` field may use.

WHY THIS MODULE EXISTS
Three places used to decide, independently, which categories are legal:

  * the shipped YAML catalogue wrote ``software``, ``cloud``, ``industrial``
    and ``healthcare``;
  * ``tests/test_catalogue.py`` allowed only security / privacy / ai /
    government / financial / other;
  * the Frameworks screen's filter row offers the ten categories below;
  * ``backend/app/routers/custom_frameworks.py`` accepted a *different* seven,
    including ``governance`` and ``operational`` which no shipped framework uses.

So a framework could be valid to the frontend, invalid to the test, and
unexpressable through the custom-framework API. Whichever list happened to run
last looked authoritative. The catalogue was right: a cloud-security standard
and a healthcare standard are genuinely different buyer segments, and folding
``cloud`` into ``security`` would make the region/category facets lie.

This module is the single declaration. The test imports it, and the API's
``Literal`` types are documented as having to stay a subset of it.
"""

from __future__ import annotations

# Ordered, because the frontend renders its category filter in this order and a
# set would make the filter row reshuffle between builds.
CANONICAL_CATEGORIES: tuple[str, ...] = (
    "security",
    "privacy",
    "ai",
    "cloud",
    "software",
    "industrial",
    "government",
    "financial",
    "healthcare",
    "other",
)

CANONICAL_CATEGORY_SET = frozenset(CANONICAL_CATEGORIES)


def is_canonical_category(value: object) -> bool:
    """True when ``value`` is a category the catalogue and UI both understand."""
    return isinstance(value, str) and value in CANONICAL_CATEGORY_SET

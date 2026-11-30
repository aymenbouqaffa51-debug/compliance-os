"""Removed adapter shim.

The third-party scanner adapter that lived here has been deleted. KratoSsec ships exactly one
scanner: `compliance_os.ka3kou3`, a first-party read-only interpreter with no external binary,
no subprocess and no vendor dependency.

WHY A SHIM AT ALL
The module is kept importable because a stale `from compliance_os import nuclei_scan` in a
deployment's own code would otherwise fail at import time. It exports nothing that can invoke
a scanner, so it cannot be used as a back door to the removed path.
"""

from __future__ import annotations

import warnings

warnings.warn(
    "compliance_os.nuclei_scan has been removed; use compliance_os.ka3kou3. "
    "KratoSsec no longer ships or invokes a third-party scanner.",
    DeprecationWarning,
    stacklevel=2,
)


def __getattr__(name):
    raise AttributeError(
        "compliance_os.nuclei_scan.%s no longer exists. The third-party adapter was removed; "
        "use compliance_os.ka3kou3 (Ka3kou3Engine)." % name
    )

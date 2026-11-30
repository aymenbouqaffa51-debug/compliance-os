# KratoSsec Compliance OS — 7.2.1

## Enterprise UI refinement and release verification

- Set the first-visit workspace to a crisp light enterprise surface while preserving saved dark mode.
- Reduced decorative glow and glass effects in shared application and marketing chrome; retained the KratoSsec crimson identity.
- Removed the sign-in panel's ambient gradient and logo glow for a more restrained, professional authentication surface.
- Kept catalogue and technical-check figures sourced from the live public catalogue facts endpoint.
- Corrected theme-token and first-paint theme tests to match the actual intended design.
- Updated the release packager to produce a correctly versioned 7.2.1 archive.
- Preserved the release exclusion rules for local credential keys, environment files, databases, caches and build output.

## Verification notes

This source package has not been certified as production-ready. The review environment lacks several declared runtime dependencies, Docker and the frontend dependency tree. See `RELEASE-READINESS-7.2.1.md` for exact test results and remaining launch gates.

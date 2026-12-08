# ADR 0002: Cap inferred confidence and force review below 0.7

- **Status:** Accepted
- **Date:** 2026-12-08

## Context

The tool's highest risk is not a missed component; it is false assurance. An SBOM that says
"OpenSSL 3.0.11" when the binary merely contained that string is worse than no SBOM, because a
person may stop looking.

Confidence is easy to invent and hard to calibrate. Without a hard rule, every new heuristic will
drift toward optimistic numbers.

## Decision

The component model enforces the honesty rules instead of trusting each collector:

- Confidence is `0.0`–`1.0`.
- `method="inferred"` is capped at `0.8`, requires notes, and requires evidence.
- Confidence `1.0` is reserved for a package-database entry the caller declared signed.
- Unsigned package-database entries are capped at `0.9`.
- Anything below `0.7` is automatically flagged `needs_review`.
- A hash-index component needs hash evidence.
- Every component needs at least one evidence pointer.

## Consequences

Easier: a heuristic cannot claim certainty even if a contributor forgets. The `review` command can
rely on `needs_review` being meaningful.

Harder: collectors cannot pass a confidence through unchecked; a new method needs an ADR or RFC
before it can exceed the caps.

Accepted: `signed=True` is a caller assertion, not proof. Signature verification remains out of
scope, and documentation says so.

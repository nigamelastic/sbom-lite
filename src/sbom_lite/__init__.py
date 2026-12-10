"""sbom-lite: read-only SBOM generation for software without source or metadata.

The public API is deliberately small. Collectors produce observations, identifiers decide
identity, and exporters serialise. Nothing in this package may write to a scanned tree.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.3.0"

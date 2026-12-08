"""Exporters: serialise components without changing their meaning.

Exporters never add, remove, or upgrade confidence. They sort deterministically, escape through
``json``, and attach the project's honesty fields (confidence, method, evidence, review state) as
properties or comments so the information survives the round trip.
"""

from __future__ import annotations

from sbom_lite.exporters.cyclonedx import render_cyclonedx, to_cyclonedx
from sbom_lite.exporters.spdx import render_spdx, to_spdx

__all__ = ["render_cyclonedx", "render_spdx", "to_cyclonedx", "to_spdx"]

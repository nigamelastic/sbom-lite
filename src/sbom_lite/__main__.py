"""Allow ``python -m sbom_lite`` to run the CLI."""

from __future__ import annotations

from sbom_lite.cli import app

if __name__ == "__main__":
    app()

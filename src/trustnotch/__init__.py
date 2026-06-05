"""TrustNotch — offline verifier for tamper-evident audit-log proofs.
Standalone verifier for proof-format-v1 bundles. No database, no network,
no application configuration. The TrustNotch server is deliberately out of
this package's trust path.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("trustnotch")
except PackageNotFoundError:  # not installed (e.g. raw source tree)
    __version__ = "0.0.0+unknown"

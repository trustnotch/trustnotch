"""TrustNotch proof verifier.

A pure, self-contained verifier for proof-format-v1 bundles. No database, no
network, no application configuration. Verify a bundle against a trusted-key
directory supplied separately::

    from trustnotch.verify import verify, load_pubkeys

    trusted = load_pubkeys(json.loads(Path("pubkeys.json").read_text()))
    result = verify(bundle, trusted)
    if result.receipt_and_inclusion_ok:
        ...

The result exposes each tier (receipt / inclusion / anchor_structural) separately
and offers no single "verified" boolean by design (see proof-format-v1 §6).
"""

from __future__ import annotations

from .core import PROOF_FORMAT_VERSION, verify
from .errors import (
    MalformedBundleError,
    MalformedKeyDirectoryError,
    UnsupportedLeafFormatError,
    UnsupportedProofFormatError,
    VerifyError,
)
from .keys import load_bundled_pubkeys, load_pubkeys
from .result import TierStatus, VerifyResult

__all__ = [
    "PROOF_FORMAT_VERSION",
    "MalformedBundleError",
    "MalformedKeyDirectoryError",
    "TierStatus",
    "UnsupportedLeafFormatError",
    "UnsupportedProofFormatError",
    "VerifyError",
    "VerifyResult",
    "load_bundled_pubkeys",
    "load_pubkeys",
    "verify",
]

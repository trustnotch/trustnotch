"""Result types for the proof verifier.

``VerifyResult`` deliberately exposes each tier separately and offers **no single
"verified" boolean**. Per proof-format-v1 §6, a bundle's trust level is the
combination of independent tiers, and the pure verifier never reaches the
chain-confirmed tier (Tier 4) — so collapsing everything to one boolean would be a
lie. The only convenience predicate is the narrowly-scoped
``receipt_and_inclusion_ok`` (the cryptographic core: signed and committed in a tree
with the stated root).
"""

from __future__ import annotations

import enum
from dataclasses import dataclass


class TierStatus(enum.Enum):
    """Outcome of a single verification tier."""

    PASS = "pass"
    FAIL = "fail"
    NA = "na"  # tier is inapplicable by design (e.g. not-yet-anchored bundle)

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class VerifyResult:
    """The outcome of verifying one proof bundle.

    Tiers (``receipt``, ``inclusion``, ``anchor_structural``) each report
    pass/fail/na. Anchor metadata is **reported, never trusted** — it is the
    server's recorded observation, surfaced so callers can see it, not a trust root.
    """

    # --- tiers ---
    receipt: TierStatus
    inclusion: TierStatus
    anchor_structural: TierStatus

    # --- recomputed, authoritative (never the bundle's echoed value) ---
    leaf_hash: bytes | None  # None if the entry could not be recomputed

    # --- reported anchor metadata (untrusted; from the bundle as-is) ---
    reported_status: str
    reported_block_height: int | None
    reported_confirmations: int

    # --- structural extraction from the OTS proof (filled by 3d.1b on anchor pass) ---
    anchor_asserted_block_height: int | None = None
    anchor_committed_root_matches: bool | None = None
    anchor_committed_block_digest: bytes | None = None

    # --- human-readable diagnostics (one per tier issue) ---
    errors: tuple[str, ...] = ()

    @property
    def receipt_and_inclusion_ok(self) -> bool:
        """The cryptographic core: receipt valid AND leaf committed under the root.

        This intentionally says nothing about anchoring or about a trustworthy
        timestamp (Tier 4), which the pure verifier cannot establish.
        """
        return self.receipt is TierStatus.PASS and self.inclusion is TierStatus.PASS

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view (e.g. for the 3d.2 endpoint or a CLI)."""
        return {
            "receipt": str(self.receipt),
            "inclusion": str(self.inclusion),
            "anchor_structural": str(self.anchor_structural),
            "leaf_hash": self.leaf_hash.hex() if self.leaf_hash is not None else None,
            "reported": {
                "ots_status": self.reported_status,
                "bitcoin_block_height": self.reported_block_height,
                "confirmations": self.reported_confirmations,
            },
            "anchor_asserted_block_height": self.anchor_asserted_block_height,
            "anchor_committed_root_matches": self.anchor_committed_root_matches,
            "anchor_committed_block_digest": (
                self.anchor_committed_block_digest.hex()
                if self.anchor_committed_block_digest is not None
                else None
            ),
            "errors": list(self.errors),
        }

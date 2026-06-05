"""Tier 3 — anchor-structural verification (offline OTS parsing).

Reproduces the parsing the server's ``ots.py`` does, using the same
``opentimestamps`` library, but WITHOUT importing the server's anchor stack
(``ots`` / ``anchoring`` / ``explorer``) — those drag in the network, the DB, and
``bitcoin.core``, which would put the server back in the trust path and break the
verifier's purity.

What this tier establishes, with no network:
  * the ``.ots`` proof is well-formed (it deserializes),
  * it commits the bundle's ``inclusion.merkle_root`` (``timestamp.msg == root``),
  * it carries a Bitcoin block attestation, and it extracts the asserted block
    height and the committed block digest (the value a Bitcoin attestation claims
    is that block's merkle root).

What it deliberately does NOT do: check that committed digest against a real
Bitcoin block header. That is Tier 4 (chain-confirmed), which needs a header source
and is out of scope for the pure verifier. The asserted height and committed digest
are surfaced precisely so a Tier-4 caller can perform that check.
"""

from __future__ import annotations

from dataclasses import dataclass

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.serialize import BytesDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile

from .result import TierStatus


@dataclass(frozen=True)
class AnchorOutcome:
    """Structural result of inspecting the OTS proof."""

    status: TierStatus
    asserted_block_height: int | None
    committed_block_digest: bytes | None
    committed_root_matches: bool | None
    error: str | None


def verify_anchor_structural(ots_proof_hex: str | None, merkle_root: bytes | None) -> AnchorOutcome:
    """Structurally verify an OTS proof and bind it to ``merkle_root``.

    ``ots_proof_hex`` is the bundle's ``anchor.ots_proof`` (lowercase hex, or None).
    ``merkle_root`` is the raw 32-byte root the verifier recomputed from the
    inclusion proof (or None if it could not be parsed).
    """
    if ots_proof_hex is None:
        return AnchorOutcome(TierStatus.NA, None, None, None, None)

    try:
        proof_bytes = bytes.fromhex(str(ots_proof_hex))
    except (ValueError, TypeError) as exc:
        return AnchorOutcome(
            TierStatus.FAIL, None, None, None, f"anchor.ots_proof is not valid hex: {exc}"
        )

    # Adversarial bytes must never crash the verifier: any parse failure is a FAIL.
    try:
        detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(proof_bytes))
    except Exception as exc:
        return AnchorOutcome(
            TierStatus.FAIL, None, None, None, f"ots_proof failed to deserialize: {exc}"
        )

    timestamp = detached.timestamp
    committed_root_matches = merkle_root is not None and timestamp.msg == merkle_root
    if not committed_root_matches:
        return AnchorOutcome(
            TierStatus.FAIL,
            None,
            None,
            False,
            "ots_proof does not commit the inclusion merkle_root",
        )

    try:
        attestations = list(timestamp.all_attestations())
    except Exception as exc:
        return AnchorOutcome(
            TierStatus.FAIL, None, None, True, f"ots_proof attestations could not be read: {exc}"
        )

    bitcoin_atts = [
        (msg, att) for msg, att in attestations if isinstance(att, BitcoinBlockHeaderAttestation)
    ]
    if bitcoin_atts:
        # Deepest (lowest-height) attestation = most confirmations, matching ots.py.
        committed_digest, deepest = min(bitcoin_atts, key=lambda pair: pair[1].height)
        return AnchorOutcome(TierStatus.PASS, deepest.height, committed_digest, True, None)

    if any(isinstance(att, PendingAttestation) for _msg, att in attestations):
        # Stamped to a calendar but not yet in a Bitcoin block: a legitimate state
        # one step past "no proof", so N/A rather than a failure.
        return AnchorOutcome(
            TierStatus.NA,
            None,
            None,
            True,
            "ots_proof commits the root via a calendar attestation but is not yet "
            "anchored to a Bitcoin block",
        )

    return AnchorOutcome(TierStatus.FAIL, None, None, True, "ots_proof contains no attestations")

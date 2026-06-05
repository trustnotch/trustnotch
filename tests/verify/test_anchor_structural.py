"""Tier-3 (anchor-structural) tests using real OTS proofs constructed in-test.

These build genuine ``opentimestamps`` detached-timestamp proofs (the same shape
ots.py produces: root -> append(nonce) -> sha256, plus an attestation) so the
verifier's anchor logic is exercised against the real library on every run — not
only against the committed prod fixtures, which require the production .ots and so
can only be checked on the server.
"""

from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime
from uuid import UUID

import pytest
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from trustnotch.merkle import leaf_dict_v1, leaf_hash_v1_from_fields, merkle_tree_hash
from trustnotch.verify import TierStatus, verify
from trustnotch.verify.anchor import verify_anchor_structural


def _build_proof(root: bytes, *, attestation: object | None) -> bytes:
    """Build a real .ots proof committing ``root``, optionally with an attestation."""
    inner = Timestamp(root)
    detached = DetachedTimestampFile(OpSHA256(), inner)
    appended = inner.ops.add(OpAppend(os.urandom(16)))
    commitment = appended.ops.add(OpSHA256())
    if attestation is not None:
        commitment.attestations.add(attestation)
    ctx = BytesSerializationContext()
    detached.serialize(ctx)
    return ctx.getbytes()


ROOT = hashlib.sha256(b"trustnotch-anchor-tier-test").digest()


def test_bitcoin_attestation_passes_and_extracts_height() -> None:
    proof = _build_proof(ROOT, attestation=BitcoinBlockHeaderAttestation(950387))
    out = verify_anchor_structural(proof.hex(), ROOT)
    assert out.status is TierStatus.PASS
    assert out.asserted_block_height == 950387
    assert out.committed_root_matches is True
    assert out.committed_block_digest is not None and len(out.committed_block_digest) == 32


def test_multiple_bitcoin_attestations_report_deepest() -> None:
    inner = Timestamp(ROOT)
    detached = DetachedTimestampFile(OpSHA256(), inner)
    commitment = inner.ops.add(OpAppend(os.urandom(16))).ops.add(OpSHA256())
    commitment.attestations.add(BitcoinBlockHeaderAttestation(950387))
    commitment.attestations.add(BitcoinBlockHeaderAttestation(961000))
    ctx = BytesSerializationContext()
    detached.serialize(ctx)
    out = verify_anchor_structural(ctx.getbytes().hex(), ROOT)
    assert out.status is TierStatus.PASS
    assert out.asserted_block_height == 950387  # lowest height = most confirmations


def test_pending_only_is_na() -> None:
    proof = _build_proof(ROOT, attestation=PendingAttestation("https://a.pool.opentimestamps.org"))
    out = verify_anchor_structural(proof.hex(), ROOT)
    assert out.status is TierStatus.NA
    assert out.committed_root_matches is True


def test_null_proof_is_na() -> None:
    out = verify_anchor_structural(None, ROOT)
    assert out.status is TierStatus.NA


def test_wrong_root_fails_binding() -> None:
    proof = _build_proof(ROOT, attestation=BitcoinBlockHeaderAttestation(950387))
    other_root = hashlib.sha256(b"some-other-batch").digest()
    out = verify_anchor_structural(proof.hex(), other_root)
    assert out.status is TierStatus.FAIL
    assert out.committed_root_matches is False


def test_corrupt_magic_fails() -> None:
    proof = bytearray(_build_proof(ROOT, attestation=BitcoinBlockHeaderAttestation(950387)))
    proof[3] ^= 0xFF  # inside the OTS magic header
    out = verify_anchor_structural(bytes(proof).hex(), ROOT)
    assert out.status is TierStatus.FAIL


def test_non_hex_proof_fails() -> None:
    out = verify_anchor_structural("zzzz", ROOT)
    assert out.status is TierStatus.FAIL


def test_none_merkle_root_fails_binding() -> None:
    proof = _build_proof(ROOT, attestation=BitcoinBlockHeaderAttestation(950387))
    out = verify_anchor_structural(proof.hex(), None)
    assert out.status is TierStatus.FAIL


def test_full_verify_reports_anchor_pass_through_bundle() -> None:
    """End-to-end through verify(): a synthetic bundle with a real Bitcoin proof."""
    eid = UUID("019e7000-0000-7000-8000-000000000123")
    aid = UUID("019e7000-0000-7000-8000-0000000000aa")
    ch = hashlib.sha256(b"anchor-e2e").hexdigest()
    ca = datetime(2026, 5, 20, 12, 0, 0, 123456, tzinfo=UTC)
    leaf = leaf_hash_v1_from_fields(eid, aid, ch, ca)
    root = merkle_tree_hash([leaf])  # single-leaf tree: root == leaf
    proof = _build_proof(root, attestation=BitcoinBlockHeaderAttestation(950000))

    bundle = {
        "version": {"proof_format": 1, "leaf_format": 1},
        "entry": leaf_dict_v1(eid, aid, ch, ca),
        "leaf_hash": leaf.hex(),
        "receipt": {"signature": "00" * 64, "key_id": 1},  # receipt not under test here
        "inclusion": {"leaf_index": 0, "tree_size": 1, "merkle_root": root.hex(), "audit_path": []},
        "anchor": {
            "ots_status": "final",
            "bitcoin_block_height": 950000,
            "bitcoin_block_hash": None,
            "bitcoin_tx_id": None,
            "confirmations": 80,
            "ots_proof": proof.hex(),
        },
    }
    res = verify(bundle, None)  # no keys: receipt NA, but inclusion + anchor exercised
    assert res.inclusion is TierStatus.PASS
    assert res.anchor_structural is TierStatus.PASS
    assert res.anchor_asserted_block_height == 950000
    assert res.reported_status == "final"


@pytest.mark.parametrize("bad", [b"", b"\x00\x01\x02", os.urandom(40)])
def test_arbitrary_garbage_never_crashes(bad: bytes) -> None:
    out = verify_anchor_structural(bad.hex(), ROOT)
    assert out.status is TierStatus.FAIL

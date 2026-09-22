"""CLI exit-code contract regression tests.

Pins the contract a CI pipeline gates on: ``trustnotch verify`` returns 0 only
when NO tier FAILED, and never renders the bundle's self-reported (untrusted)
anchor metadata as if it were verified. Guards the 2026-09 regression where a
bundle with a corrupt OTS proof printed "verified" and exited 0.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from trustnotch import cli
from trustnotch.hashing import canonicalize_payload
from trustnotch.merkle import LEAF_PREFIX, leaf_dict_v1

_ENTRY_ID = UUID("019e7a05-0000-7000-8000-000000000001")
_ACCOUNT_ID = UUID("019e7a05-0000-7000-8000-0000000000aa")


def _ots(root: bytes, *, attestation: object) -> bytes:
    ts = Timestamp(root)
    ts.attestations.add(attestation)
    det = DetachedTimestampFile(OpSHA256(), ts)
    ctx = BytesSerializationContext()
    det.serialize(ctx)
    return ctx.getbytes()


@pytest.fixture
def signed(tmp_path: Path):
    """A valid, fully-verifiable single-leaf bundle plus its pubkeys.json path.

    Returns a builder ``make(anchor=<dict>)`` so each test picks its anchor state.
    """
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes_raw()
    key_id = 1
    keys_path = tmp_path / "pubkeys.json"
    keys_path.write_text(
        json.dumps(
            {
                "keys": [
                    {
                        "key_id": key_id,
                        "algorithm": "Ed25519",
                        "public_key_b64": base64.b64encode(pub).decode(),
                        "status": "active",
                    }
                ]
            }
        )
    )
    canonical = leaf_dict_v1(
        _ENTRY_ID,
        _ACCOUNT_ID,
        hashlib.sha256(b"hello").hexdigest(),
        datetime(2026, 5, 30, 12, 0, 0, tzinfo=UTC),
    )
    leaf = hashlib.sha256(LEAF_PREFIX + canonicalize_payload(canonical)).digest()
    root = leaf  # RFC 6962 MTH of a single leaf
    signature = sk.sign(leaf)

    def make(anchor: dict, name: str = "bundle.json") -> str:
        bundle = {
            "version": {"proof_format": 1, "leaf_format": 1},
            "entry": canonical,
            "leaf_hash": leaf.hex(),
            "receipt": {"key_id": key_id, "signature": signature.hex()},
            "inclusion": {
                "leaf_index": 0,
                "tree_size": 1,
                "merkle_root": root.hex(),
                "audit_path": [],
            },
            "anchor": anchor,
        }
        p = tmp_path / name
        p.write_text(json.dumps(bundle))
        return str(p)

    good_ots = _ots(root, attestation=BitcoinBlockHeaderAttestation(800000)).hex()
    pending_ots = _ots(root, attestation=PendingAttestation("https://a.calendar")).hex()
    corrupt = bytearray(bytes.fromhex(good_ots))
    corrupt[3] ^= 0x9A ^ 0x65  # flip the OTS magic (Vera's 0x65 -> 0x9a)
    corrupt_ots = corrupt.hex()

    return make, str(keys_path), good_ots, pending_ots, corrupt_ots


def test_fully_verified_bundle_exits_0(signed, capsys):
    make, keys, good_ots, _pending, _corrupt = signed
    path = make(
        {
            "ots_proof": good_ots,
            "ots_status": "final",
            "bitcoin_block_height": 800000,
            "confirmations": 99,
        }
    )
    rc = cli.main(["verify", "--keys", keys, path])
    out = capsys.readouterr().out
    assert rc == 0
    assert "verified" in out and "NOT verified" not in out
    assert "asserted block 800000" in out


def test_pending_anchor_still_verifies(signed, capsys):
    make, keys, _good, pending_ots, _corrupt = signed
    path = make(
        {
            "ots_proof": pending_ots,
            "ots_status": "pending",
            "bitcoin_block_height": None,
            "confirmations": 0,
        }
    )
    rc = cli.main(["verify", "--keys", keys, path])
    out = capsys.readouterr().out
    assert rc == 0  # anchor NA is not a failure
    assert "anchoring not yet confirmed" in out


def test_corrupt_anchor_fails_verdict_and_exit(signed, capsys):
    make, keys, _good, _pending, corrupt_ots = signed
    path = make(
        {
            "ots_proof": corrupt_ots,
            "ots_status": "final",
            "bitcoin_block_height": 950387,
            "confirmations": 79,
        }
    )
    rc = cli.main(["verify", "--keys", keys, path])
    out = capsys.readouterr().out
    assert rc == 1  # THE regression: anchor_structural fail must not exit 0
    assert "NOT verified" in out
    assert "anchor_structural" in out


def test_corrupt_anchor_fails_under_offline(signed, capsys):
    make, _keys, _good, _pending, corrupt_ots = signed
    path = make(
        {
            "ots_proof": corrupt_ots,
            "ots_status": "final",
            "bitcoin_block_height": 950387,
            "confirmations": 79,
        }
    )
    rc = cli.main(["verify", "--offline", path])
    out = capsys.readouterr().out
    assert rc == 1  # offline verdict must also honour anchor failure
    assert "NOT verified" in out


def test_untrusted_reported_metadata_not_shown_on_fail(signed, capsys):
    """A broken bundle's self-declared block/confirmations must never print as fact."""
    make, keys, _good, _pending, corrupt_ots = signed
    path = make(
        {
            "ots_proof": corrupt_ots,
            "ots_status": "confirmed",
            "bitcoin_block_height": 999999,
            "confirmations": 12345,
        }
    )
    cli.main(["verify", "--keys", keys, path])
    out = capsys.readouterr().out
    assert "999999" not in out
    assert "12345" not in out


def test_json_still_carries_reported_under_its_own_key(signed, capsys):
    """--json keeps the reported (untrusted) echo, clearly namespaced under 'reported'."""
    make, keys, _good, _pending, corrupt_ots = signed
    path = make(
        {
            "ots_proof": corrupt_ots,
            "ots_status": "confirmed",
            "bitcoin_block_height": 999999,
            "confirmations": 12345,
        }
    )
    cli.main(["verify", "--keys", keys, "--json", path])
    doc = json.loads(capsys.readouterr().out)
    assert doc["reported"]["bitcoin_block_height"] == 999999
    assert doc["anchor_structural"] == "fail"

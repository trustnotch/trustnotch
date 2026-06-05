"""Unit tests for the proof verifier (3d.1a).

Drives the committed conformance fixtures (tests/fixtures/proof/) through
``verify()`` and asserts the per-tier results. The anchor-structural tier is
exercised only for the not-yet-anchored case here; the three prod-derived anchor
fixtures are marked xfail until 3d.1b implements OTS parsing (strict, so they flip
to a failure once they start passing and remind us to drop the marker).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from trustnotch.verify import (
    MalformedBundleError,
    TierStatus,
    UnsupportedLeafFormatError,
    UnsupportedProofFormatError,
    load_pubkeys,
    verify,
)

FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "proof"
REPO_ROOT = Path(__file__).resolve().parents[2]

# Fixtures whose anchor is prod-derived (real .ots); their anchor tier is deferred.
PROD_FIXTURES = {"production_final", "anchor_confirmed", "neg_malformed_ots"}

ALL_FIXTURES = sorted(
    p.stem for p in FIXTURE_DIR.glob("*.json") if p.name != "pubkeys.fixture.json"
)
NA_FIXTURES = [n for n in ALL_FIXTURES if n not in PROD_FIXTURES]


def _load_fixture(name: str) -> dict:
    return json.loads((FIXTURE_DIR / f"{name}.json").read_text())


# The package's committed key directory (production key id 1). The prod fixtures'
# receipts were signed by this key and must verify against it, so we read it
# directly by path rather than through any patchable default-key loader.
REAL_PUBKEYS_FILE = REPO_ROOT / "src" / "trustnotch" / "pubkeys.json"


def _keys_for(trusted_keys_name: str) -> dict[int, bytes]:
    if trusted_keys_name == "pubkeys.fixture.json":
        return load_pubkeys(json.loads((FIXTURE_DIR / "pubkeys.fixture.json").read_text()))
    if trusted_keys_name == "pubkeys.json":
        if not REAL_PUBKEYS_FILE.exists():
            pytest.skip(f"committed key directory not found at {REAL_PUBKEYS_FILE}")
        return load_pubkeys(json.loads(REAL_PUBKEYS_FILE.read_text()))
    raise AssertionError(f"unknown trusted_keys directory: {trusted_keys_name}")


def _good_bundle_and_keys() -> tuple[dict, dict[int, bytes]]:
    fx = _load_fixture("multi_interior")
    return fx["bundle"], _keys_for(fx["trusted_keys"])


def _clone(bundle: dict) -> dict:
    return json.loads(json.dumps(bundle))


# --- fixture-driven tier checks ----------------------------------------------


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_receipt_and_inclusion_tiers(name: str) -> None:
    fx = _load_fixture(name)
    res = verify(fx["bundle"], _keys_for(fx["trusted_keys"]))
    exp = fx["expected"]
    assert str(res.receipt) == exp["receipt"]
    assert str(res.inclusion) == exp["inclusion"]
    assert res.reported_status == exp["reported_status"]


@pytest.mark.parametrize("name", NA_FIXTURES)
def test_anchor_na_when_unanchored(name: str) -> None:
    fx = _load_fixture(name)
    res = verify(fx["bundle"], None)  # anchor tier is independent of keys
    assert res.anchor_structural is TierStatus.NA
    assert fx["expected"]["anchor_structural"] == "na"


@pytest.mark.parametrize("name", sorted(PROD_FIXTURES))
def test_anchor_structural_tier(name: str) -> None:
    fx = _load_fixture(name)
    res = verify(fx["bundle"], None)  # anchor tier is independent of keys
    exp = fx["expected"]
    assert str(res.anchor_structural) == exp["anchor_structural"]
    if exp["anchor_structural"] == "pass":
        # a passing anchor must surface the asserted height and confirm the binding
        assert res.anchor_asserted_block_height is not None
        assert res.anchor_committed_root_matches is True
        assert res.anchor_committed_block_digest is not None


# --- behavior tests ----------------------------------------------------------


def test_offline_mode_skips_receipt_keeps_inclusion() -> None:
    bundle, _ = _good_bundle_and_keys()
    res = verify(bundle, None)
    assert res.receipt is TierStatus.NA
    assert res.inclusion is TierStatus.PASS


def test_receipt_and_inclusion_ok_predicate() -> None:
    bundle, keys = _good_bundle_and_keys()
    assert verify(bundle, keys).receipt_and_inclusion_ok is True
    bad = _load_fixture("neg_bad_receipt")["bundle"]
    assert verify(bad, _keys_for("pubkeys.fixture.json")).receipt_and_inclusion_ok is False


def test_unknown_key_id_fails_receipt() -> None:
    bundle, keys = _good_bundle_and_keys()
    b = _clone(bundle)
    b["receipt"]["key_id"] = 999
    assert verify(b, keys).receipt is TierStatus.FAIL


def test_unsupported_proof_format_raises() -> None:
    bundle, keys = _good_bundle_and_keys()
    b = _clone(bundle)
    b["version"]["proof_format"] = 2
    with pytest.raises(UnsupportedProofFormatError):
        verify(b, keys)


def test_unsupported_leaf_format_raises() -> None:
    bundle, keys = _good_bundle_and_keys()
    b = _clone(bundle)
    b["version"]["leaf_format"] = 9
    with pytest.raises(UnsupportedLeafFormatError):
        verify(b, keys)


def test_missing_group_raises_malformed() -> None:
    bundle, keys = _good_bundle_and_keys()
    b = _clone(bundle)
    del b["inclusion"]
    with pytest.raises(MalformedBundleError):
        verify(b, keys)


def test_adversarial_inputs_fail_without_crashing() -> None:
    bundle, keys = _good_bundle_and_keys()
    short_sig = _clone(bundle)
    short_sig["receipt"]["signature"] = "abcd"
    assert verify(short_sig, keys).receipt is TierStatus.FAIL

    bad_hex = _clone(bundle)
    bad_hex["inclusion"]["audit_path"] = ["zzzz"]
    assert verify(bad_hex, keys).inclusion is TierStatus.FAIL


def test_non_canonical_uuid_is_rejected() -> None:
    bundle, keys = _good_bundle_and_keys()
    b = _clone(bundle)
    b["entry"]["id"] = b["entry"]["id"].upper()
    res = verify(b, keys)
    assert res.receipt is TierStatus.FAIL
    assert res.inclusion is TierStatus.FAIL


def test_tampered_entry_breaks_both_tiers_and_notes_echo() -> None:
    fx = _load_fixture("neg_tampered_entry")
    res = verify(fx["bundle"], _keys_for("pubkeys.fixture.json"))
    assert res.receipt is TierStatus.FAIL
    assert res.inclusion is TierStatus.FAIL
    assert any("echoed leaf_hash" in e for e in res.errors)

"""The pure proof verifier: ``verify(bundle, trusted_keys) -> VerifyResult``.

No DB, no network, no app config. Reuses the canonical leaf/tree primitives from
``trustnotch.merkle`` / ``.hashing`` verbatim (single source of truth); the
only thing reimplemented here is the receipt's key handling, which verifies against
the *passed-in* key rather than the server's configured key directory — that is the
"server is not in the trust path" requirement (proof-format-v1 §6).

Error policy (§6): unknown format or not-a-bundle → raise; field-level corruption in
a well-shaped bundle → ``fail`` the affected tier and record an error, never crash.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from trustnotch.hashing import canonicalize_payload
from trustnotch.merkle import (
    CURRENT_LEAF_FORMAT_VERSION,
    LEAF_PREFIX,
    leaf_dict_v1,
    verify_inclusion,
)

from .anchor import verify_anchor_structural
from .errors import MalformedBundleError, UnsupportedLeafFormatError, UnsupportedProofFormatError
from .result import TierStatus, VerifyResult

PROOF_FORMAT_VERSION = 1
_CREATED_AT_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_REQUIRED_GROUPS = ("version", "entry", "receipt", "inclusion", "anchor")
_SIG_LEN = 64
_HASH_LEN = 32


def verify(
    bundle: Mapping[str, Any],
    trusted_keys: Mapping[int, bytes] | None,
) -> VerifyResult:
    """Verify a proof bundle against an explicit trusted-key directory.

    ``trusted_keys`` maps ``key_id -> raw 32-byte Ed25519 public key``. Pass ``None``
    to skip the receipt tier entirely (offline inclusion-only check); the receipt
    tier is then reported as ``na`` rather than ``fail``.
    """
    _require_structure(bundle)
    leaf_format = _validate_version(bundle)

    errors: list[str] = []
    leaf, leaf_err = _recompute_leaf(bundle["entry"], leaf_format)
    if leaf_err is not None:
        errors.append(leaf_err)

    # Echoed leaf_hash is convenience-only; recompute is authoritative. Surface a
    # mismatch as a diagnostic (it is how a tampered entry shows up against an
    # untampered echo), but never rely on the echoed value.
    echoed = bundle.get("leaf_hash")
    if leaf is not None and isinstance(echoed, str) and echoed != leaf.hex():
        errors.append("echoed leaf_hash does not match recomputed value (recomputed used)")

    if leaf is None:
        receipt, inclusion = TierStatus.FAIL, TierStatus.FAIL
    else:
        receipt, r_err = _verify_receipt(leaf, bundle["receipt"], trusted_keys)
        inclusion, i_err = _verify_inclusion(leaf, bundle["inclusion"])
        if r_err is not None:
            errors.append(r_err)
        if i_err is not None:
            errors.append(i_err)

    anchor = bundle["anchor"]
    anchor_outcome = verify_anchor_structural(
        anchor.get("ots_proof"), _parse_merkle_root(bundle["inclusion"])
    )
    if anchor_outcome.error is not None:
        errors.append(anchor_outcome.error)

    return VerifyResult(
        receipt=receipt,
        inclusion=inclusion,
        anchor_structural=anchor_outcome.status,
        leaf_hash=leaf,
        reported_status=str(anchor.get("ots_status", "")),
        reported_block_height=anchor.get("bitcoin_block_height"),
        reported_confirmations=int(anchor.get("confirmations") or 0),
        anchor_asserted_block_height=anchor_outcome.asserted_block_height,
        anchor_committed_root_matches=anchor_outcome.committed_root_matches,
        anchor_committed_block_digest=anchor_outcome.committed_block_digest,
        errors=tuple(errors),
    )


# --- structure & version -----------------------------------------------------


def _require_structure(bundle: Mapping[str, Any]) -> None:
    if not isinstance(bundle, Mapping):
        raise MalformedBundleError("bundle must be a JSON object")
    missing = [g for g in _REQUIRED_GROUPS if g not in bundle]
    if missing:
        raise MalformedBundleError(f"bundle is missing required group(s): {missing}")
    for g in _REQUIRED_GROUPS:
        if not isinstance(bundle[g], Mapping):
            raise MalformedBundleError(f"bundle group '{g}' must be an object")


def _validate_version(bundle: Mapping[str, Any]) -> int:
    version = bundle["version"]
    try:
        proof_format = int(version["proof_format"])
        leaf_format = int(version["leaf_format"])
    except (KeyError, ValueError, TypeError) as exc:
        raise MalformedBundleError(
            "version must contain integer proof_format and leaf_format"
        ) from exc
    if proof_format != PROOF_FORMAT_VERSION:
        raise UnsupportedProofFormatError(
            f"proof_format {proof_format} is not supported (this verifier implements "
            f"{PROOF_FORMAT_VERSION})"
        )
    if leaf_format != CURRENT_LEAF_FORMAT_VERSION:
        raise UnsupportedLeafFormatError(
            f"leaf_format {leaf_format} is not supported (this verifier implements "
            f"{CURRENT_LEAF_FORMAT_VERSION})"
        )
    return leaf_format


# --- leaf recomputation ------------------------------------------------------


def _recompute_leaf(entry: Mapping[str, Any], leaf_format: int) -> tuple[bytes | None, str | None]:
    """Recompute the leaf hash from the entry quad.

    Reuses ``leaf_dict_v1`` + ``canonicalize_payload`` (single source of truth) and
    enforces that the bundle's entry is already in canonical form: a non-canonical
    UUID or timestamp would hash differently from what the server signed, so we
    reject it rather than silently normalizing. ``leaf_format`` is validated upstream
    to be the current version; the parameter exists for future dispatch.
    """
    try:
        entry_id = UUID(str(entry["id"]))
        account_id = UUID(str(entry["account_id"]))
        content_hash = entry["content_hash"]
        if not isinstance(content_hash, str):
            return None, "entry.content_hash must be a string"
        created_at = datetime.strptime(str(entry["created_at"]), _CREATED_AT_FORMAT).replace(
            tzinfo=UTC
        )
    except (KeyError, ValueError, TypeError) as exc:
        return None, f"entry fields are malformed or unparseable: {exc}"

    canonical = leaf_dict_v1(entry_id, account_id, content_hash, created_at)
    for key in ("id", "account_id", "created_at"):
        if canonical[key] != entry.get(key):
            return None, f"entry.{key} is not in canonical form; refusing to normalize"

    leaf = hashlib.sha256(LEAF_PREFIX + canonicalize_payload(canonical)).digest()
    return leaf, None


# --- tier: receipt -----------------------------------------------------------


def _verify_receipt(
    leaf: bytes,
    receipt: Mapping[str, Any],
    trusted_keys: Mapping[int, bytes] | None,
) -> tuple[TierStatus, str | None]:
    if trusted_keys is None:
        return TierStatus.NA, None  # no key directory supplied: receipt not evaluated

    try:
        key_id = int(receipt["key_id"])
        signature = bytes.fromhex(str(receipt["signature"]))
    except (KeyError, ValueError, TypeError) as exc:
        return TierStatus.FAIL, f"receipt is malformed: {exc}"

    if len(signature) != _SIG_LEN:
        return TierStatus.FAIL, f"receipt.signature must be {_SIG_LEN} bytes"

    pub = trusted_keys.get(key_id)
    if pub is None:
        return TierStatus.FAIL, f"receipt.key_id {key_id} is not in the trusted-key set"

    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(signature, leaf)
    except (InvalidSignature, ValueError):
        return TierStatus.FAIL, "receipt signature does not verify against the recomputed leaf"
    return TierStatus.PASS, None


# --- tier: inclusion ---------------------------------------------------------


def _verify_inclusion(leaf: bytes, inclusion: Mapping[str, Any]) -> tuple[TierStatus, str | None]:
    try:
        leaf_index = inclusion["leaf_index"]
        tree_size = inclusion["tree_size"]
        root = bytes.fromhex(str(inclusion["merkle_root"]))
        audit_path = [bytes.fromhex(str(h)) for h in inclusion["audit_path"]]
    except (KeyError, ValueError, TypeError) as exc:
        return TierStatus.FAIL, f"inclusion fields are malformed: {exc}"

    if not isinstance(leaf_index, int) or not isinstance(tree_size, int):
        return TierStatus.FAIL, "inclusion.leaf_index and tree_size must be integers"
    if isinstance(leaf_index, bool) or isinstance(tree_size, bool):
        return TierStatus.FAIL, "inclusion.leaf_index and tree_size must be integers"
    if len(root) != _HASH_LEN or any(len(h) != _HASH_LEN for h in audit_path):
        return TierStatus.FAIL, f"inclusion hashes must be {_HASH_LEN} bytes"

    if verify_inclusion(leaf, leaf_index, tree_size, audit_path, root):
        return TierStatus.PASS, None
    return TierStatus.FAIL, "inclusion proof does not reconstruct the stated merkle_root"


# --- anchor binding helper ---------------------------------------------------


def _parse_merkle_root(inclusion: Mapping[str, Any]) -> bytes | None:
    """Parse inclusion.merkle_root to raw bytes for the anchor binding (or None)."""
    try:
        root = bytes.fromhex(str(inclusion.get("merkle_root")))
    except (ValueError, TypeError):
        return None
    return root if len(root) == _HASH_LEN else None

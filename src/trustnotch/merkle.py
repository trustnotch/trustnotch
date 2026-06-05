"""Merkle tree leaf serialization (and, later, the RFC 6962 tree builder).

Leaf format version 1 (LOCKED — will exist and be readable forever):

    leaf_hash = SHA256(0x00 || canonicalize_payload({
        "id":           str(LogEntry.id),
        "account_id":   str(LogEntry.account_id),
        "content_hash": LogEntry.content_hash,                  # hex string
        "created_at":   ISO 8601 in UTC with microseconds & Z,  # "2026-05-10T19:38:05.277058Z"
    }))

The 0x00 prefix is RFC 6962's leaf-domain separator: it prevents
second-preimage attacks where an attacker could supply a forged "leaf"
that happens to hash the same as some internal node. (Internal nodes
will use a 0x01 prefix when we build the tree in 3a.3.)

Format versioning: when this needs to change, add `leaf_dict_v2` /
`leaf_hash_v2` and bump `CURRENT_LEAF_FORMAT_VERSION`. Never modify
v1 — existing batches' proofs depend on byte-stability forever.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import UUID

from trustnotch.hashing import canonicalize_payload


class _LeafEntry(Protocol):
    """Structural type for any object carrying the four leaf-hash fields.

    The server's ``LogEntry`` ORM model satisfies this without explicit
    inheritance, keeping this module free of any dependency on the server.
    """

    id: UUID
    account_id: UUID
    content_hash: str
    created_at: datetime


# Bumped on each leaf-format revision. Stored on every batch row in
# merkle_batches.leaf_format_version so verifiers pick the right
# reconstruction logic.
CURRENT_LEAF_FORMAT_VERSION = 1

# RFC 6962 domain separator for leaves. Internal nodes will use 0x01.
LEAF_PREFIX = b"\x00"


def _serialize_datetime(dt: datetime) -> str:
    """Canonical ISO 8601 in UTC with microsecond precision and Z suffix.

    Examples:
        2026-05-10T19:38:05.277058Z

    Verifiers must reproduce this exact string from the corresponding
    log_entries.created_at value. Naive datetimes are rejected; non-UTC
    timezones are converted to UTC.
    """
    if dt.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def leaf_dict_v1(
    entry_id: UUID,
    account_id: UUID,
    content_hash: str,
    created_at: datetime,
) -> dict[str, Any]:
    """Build the v1 leaf dict for the given log entry fields.

    Returned dict is what gets canonicalized and hashed. Exposed so
    external verifiers can reproduce the structure independently.
    """
    return {
        "id": str(entry_id),
        "account_id": str(account_id),
        "content_hash": content_hash,
        "created_at": _serialize_datetime(created_at),
    }


def leaf_hash_v1_from_fields(
    entry_id: UUID,
    account_id: UUID,
    content_hash: str,
    created_at: datetime,
) -> bytes:
    """Compute the v1 leaf hash from raw entry fields.

    Returns 32 bytes. Use this in verification code where the LogEntry
    ORM object isn't available — only the public fields.
    """
    canonical = canonicalize_payload(leaf_dict_v1(entry_id, account_id, content_hash, created_at))
    return hashlib.sha256(LEAF_PREFIX + canonical).digest()


def leaf_hash_v1(entry: _LeafEntry) -> bytes:
    """Compute the v1 leaf hash for an entry satisfying the leaf-field Protocol."""
    return leaf_hash_v1_from_fields(
        entry_id=entry.id,
        account_id=entry.account_id,
        content_hash=entry.content_hash,
        created_at=entry.created_at,
    )


# --- RFC 6962 internal node hashing ---

# RFC 6962 domain separator for internal nodes (distinct from LEAF_PREFIX).
NODE_PREFIX = b"\x01"


def _hash_node(left: bytes, right: bytes) -> bytes:
    """RFC 6962 internal node hash: SHA256(0x01 || left || right)."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _largest_power_of_2_less_than(n: int) -> int:
    """Largest 2^k strictly less than n. n=2 -> 1, n=3 -> 2, n=4 -> 2, n=5 -> 4.

    Used by RFC 6962's tree-split rule: a tree of n leaves splits into
    a left subtree of size k = this function's output, and a right
    subtree of size n - k. The left subtree is always a perfect
    binary tree.
    """
    if n < 2:
        raise ValueError(f"n must be >= 2, got {n}")
    return 1 << ((n - 1).bit_length() - 1)


# --- Tree root computation ---


def merkle_tree_hash(leaves: list[bytes]) -> bytes:
    """RFC 6962 Merkle tree hash (root) for the given pre-hashed leaves.

    Each element of `leaves` is an already-hashed 32-byte leaf value
    (e.g., output of `leaf_hash_v1`). NOT raw leaf data.

    Empty tree -> SHA-256 of the empty string, per RFC 6962 section 2.1.
    """
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = _largest_power_of_2_less_than(n)
    return _hash_node(
        merkle_tree_hash(leaves[:k]),
        merkle_tree_hash(leaves[k:]),
    )


# --- Inclusion proof generation ---


def inclusion_proof(leaves: list[bytes], leaf_index: int) -> list[bytes]:
    """RFC 6962 inclusion proof for the leaf at `leaf_index`.

    Returns the ordered list of sibling hashes from leaf to root.
    Combined with the leaf hash and the tree size, lets a verifier
    reconstruct the root.
    """
    n = len(leaves)
    if not 0 <= leaf_index < n:
        raise ValueError(f"leaf_index {leaf_index} out of range for tree of size {n}")
    if n == 1:
        return []
    k = _largest_power_of_2_less_than(n)
    if leaf_index < k:
        return [*inclusion_proof(leaves[:k], leaf_index), merkle_tree_hash(leaves[k:])]
    return [*inclusion_proof(leaves[k:], leaf_index - k), merkle_tree_hash(leaves[:k])]


# --- Inclusion proof verification ---


def verify_inclusion(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof: list[bytes],
    root: bytes,
) -> bool:
    """Verify an RFC 6962 inclusion proof.

    Returns True iff combining `leaf_hash` (already-hashed, prefix
    applied) with `proof` per RFC 6962 section 2.1.1 produces `root`,
    consistent with position `leaf_index` in a tree of size `tree_size`.

    This function is self-contained — no DB, no app state. External
    verifiers (in any language) reproduce this exact algorithm.
    """
    if leaf_index < 0 or leaf_index >= tree_size:
        return False
    if tree_size == 1:
        return len(proof) == 0 and leaf_hash == root

    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash

    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            # Sibling is on our left: r = H(0x01 || sibling || r).
            r = _hash_node(p, r)
            if not (fn & 1):
                # fn was even but equal to sn — we're at the right edge
                # of an unbalanced subtree. Advance until fn is odd or
                # sn reaches 0.
                while not (fn & 1) and sn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            # Sibling is on our right: r = H(0x01 || r || sibling).
            r = _hash_node(r, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == root

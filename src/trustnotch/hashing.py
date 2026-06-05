"""Canonicalization and content hashing for log entries.

The content_hash is a deterministic SHA-256 of the canonicalized
payload — the durable content identifier for a log entry. Same
payload -> same hash, regardless of key order or whitespace.

Currently uses Python's sort_keys + minimal separators for
canonicalization. Sufficient while content_hash is internal-only
(audit field, dedup key). When Stage 3 ships externally verifiable
Merkle proofs we'll likely switch to RFC 8785 (JCS) for full
interoperability with non-Python verifiers; existing hashes will
need to be re-anchored at that point.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonicalize_payload(payload: Any) -> bytes:
    """Return the canonical byte representation of a JSON-serializable value.

    Sorts dict keys recursively, uses no whitespace between tokens, and
    preserves non-ASCII characters as UTF-8 (rather than \\uXXXX escapes).
    The result is bit-deterministic for any logically-equivalent input.
    """
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def content_hash(payload: Any) -> str:
    """SHA-256 hex digest of the canonicalized payload (64 lowercase hex chars)."""
    return hashlib.sha256(canonicalize_payload(payload)).hexdigest()

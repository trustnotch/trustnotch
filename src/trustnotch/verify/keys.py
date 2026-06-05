"""Loading trusted keys from a published ``pubkeys.json`` directory.

This is kept separate from :func:`~trustnotch.verify.core.verify`, which is
pure and takes already-decoded keys. Callers that have a file do the I/O themselves
and pass the result in — matching proof-format-v1 §7 ("trusted keys supplied
separately"). ``status`` does NOT gate loading: a ``retired`` key still validates
the receipts it signed (§7), so all algorithm-compatible keys are loaded regardless
of status.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from importlib.resources import files
from typing import Any

from .errors import MalformedKeyDirectoryError

_ED25519 = "Ed25519"
_ED25519_RAW_LEN = 32


def load_pubkeys(directory: Mapping[str, Any]) -> dict[int, bytes]:
    """Parse a ``pubkeys.json`` structure into ``{key_id: raw_32_byte_pubkey}``.

    Only Ed25519 keys are loaded (the only algorithm the v1 receipt verifier
    understands); other algorithms are skipped so future key types can coexist in
    the same published directory. Raises :class:`MalformedKeyDirectoryError` if the
    structure or an Ed25519 key is malformed.
    """
    keys_field = directory.get("keys")
    if not isinstance(keys_field, list):
        raise MalformedKeyDirectoryError("key directory must contain a 'keys' list")

    out: dict[int, bytes] = {}
    for i, entry in enumerate(keys_field):
        if not isinstance(entry, Mapping):
            raise MalformedKeyDirectoryError(f"keys[{i}] is not an object")
        if entry.get("algorithm") != _ED25519:
            continue  # forward-compat: skip key types this verifier can't use
        try:
            key_id = int(entry["key_id"])
            raw = base64.b64decode(entry["public_key_b64"], validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise MalformedKeyDirectoryError(f"keys[{i}] is malformed: {exc}") from exc
        if len(raw) != _ED25519_RAW_LEN:
            raise MalformedKeyDirectoryError(
                f"keys[{i}] public key is {len(raw)} bytes, expected {_ED25519_RAW_LEN}"
            )
        out[key_id] = raw
    return out


def load_bundled_pubkeys() -> dict[int, bytes]:
    """Load the trusted-key directory bundled with this package.

    Reads the ``pubkeys.json`` shipped inside ``trustnotch`` and parses it via
    :func:`load_pubkeys`. This is the default trusted-key source for the CLI and
    for any caller that wants to verify against the keys the package was published
    with, independent of any live TrustNotch server.
    """
    raw = (files("trustnotch") / "pubkeys.json").read_text(encoding="utf-8")
    return load_pubkeys(json.loads(raw))

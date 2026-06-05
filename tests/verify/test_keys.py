"""Tests for the bundled trusted-key directory loader."""

from __future__ import annotations

from trustnotch.verify import load_bundled_pubkeys


def test_load_bundled_pubkeys_includes_production_key() -> None:
    keys = load_bundled_pubkeys()
    assert 1 in keys, "production signing key id 1 must ship with the package"
    assert len(keys[1]) == 32, "Ed25519 public keys are 32 raw bytes"

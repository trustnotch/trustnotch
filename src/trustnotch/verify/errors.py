"""Exceptions raised by the proof verifier.

Distinction (see proof-format-v1 §6 and the 3d.1 design notes):

* These exceptions mean "this input is not a verifiable bundle at all" — a missing
  group, a not-a-dict input, or a format this verifier does not implement.
* They are NOT raised for cryptographic failures or for field-level corruption
  inside an otherwise well-shaped bundle. Those are reported as ``fail`` tiers on a
  :class:`~trustnotch.verify.result.VerifyResult`, never as exceptions, so an
  adversarial-but-well-shaped bundle always yields a result instead of crashing.
"""

from __future__ import annotations


class VerifyError(Exception):
    """Base class for all verifier errors."""


class MalformedBundleError(VerifyError):
    """The input is not a structurally valid proof bundle (e.g. missing groups)."""


class UnsupportedProofFormatError(VerifyError):
    """The bundle's ``version.proof_format`` is not implemented by this verifier."""


class UnsupportedLeafFormatError(VerifyError):
    """The bundle's ``version.leaf_format`` is not implemented by this verifier."""


class MalformedKeyDirectoryError(VerifyError):
    """A trusted-key directory (pubkeys.json structure) could not be parsed."""

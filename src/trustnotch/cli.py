"""Command-line interface for the TrustNotch verifier.

``trustnotch verify <bundle.json>`` verifies a proof bundle offline against the
trusted keys bundled with this package (or a directory you supply). The TrustNotch
server is never in the trust path.

Exit-code contract (the value a CI pipeline gates on):

    0  verified   -- no tier FAILED. Tiers reported ``na`` (receipt under
                    ``--offline``; anchoring not yet on Bitcoin) are not failures.
    1  NOT verified -- at least one tier FAILED (receipt, inclusion, or
                    anchor_structural).
    2  input error -- the bundle could not be read or is not a proof bundle.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .verify import (
    TierStatus,
    VerifyError,
    VerifyResult,
    load_bundled_pubkeys,
    load_pubkeys,
    verify,
)

_EXIT_OK = 0
_EXIT_FAILED = 1
_EXIT_INPUT_ERROR = 2

_TIERS = ("receipt", "inclusion", "anchor_structural")


def _load_keys(keys_path: str | None) -> dict[int, bytes]:
    """Bundled keys by default, or a pubkeys.json directory the caller supplies."""
    if keys_path is None:
        return load_bundled_pubkeys()
    return load_pubkeys(json.loads(Path(keys_path).read_text(encoding="utf-8")))


def _failed_tiers(result: VerifyResult) -> list[str]:
    """Names of tiers that FAILED. NA and PASS are not failures."""
    return [name for name in _TIERS if getattr(result, name) is TierStatus.FAIL]


def _format_anchor(result: VerifyResult) -> str:
    """Render the anchor line WITHOUT ever presenting the bundle's self-declared
    anchor metadata as established fact.

    The only anchor datum this pure verifier establishes is the block height
    extracted from the OTS proof itself (``anchor_asserted_block_height``), and only
    when ``anchor_structural`` passed. The bundle's ``ots_status`` /
    ``bitcoin_block_height`` / ``confirmations`` are the server's *reported, never
    trusted* claim (see result.py) and belong to Tier 4, which this tool cannot
    check -- so they are never printed here as if verified. They remain available,
    clearly under ``reported``, in ``--json`` output.
    """
    status = result.anchor_structural
    if status is TierStatus.PASS:
        return (
            f"structurally verified -- asserted block "
            f"{result.anchor_asserted_block_height} (extracted from the proof); "
            f"confirmation depth is not checked by this tool"
        )
    if status is TierStatus.NA:
        return "not yet anchored to Bitcoin (nothing to verify at this tier)"
    return "UNVERIFIED -- anchor proof did not verify (see errors below)"


def _format_human(result: VerifyResult) -> str:
    lines = [
        f"receipt:            {result.receipt}",
        f"inclusion:          {result.inclusion}",
        f"anchor_structural:  {result.anchor_structural}",
        "",
        f"anchor:             {_format_anchor(result)}",
    ]
    if result.errors:
        lines += ["", "errors:", *(f"  - {e}" for e in result.errors)]
    return "\n".join(lines)


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: could not read bundle: {exc}", file=sys.stderr)
        return _EXIT_INPUT_ERROR

    trusted_keys = None if args.offline else _load_keys(args.keys)

    try:
        result = verify(bundle, trusted_keys)
    except VerifyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _EXIT_INPUT_ERROR

    failed = _failed_tiers(result)
    ok = not failed

    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(_format_human(result))
        if ok:
            notes = []
            if args.offline:
                notes.append("receipt not checked: --offline")
            if result.anchor_structural is TierStatus.NA:
                notes.append("anchoring not yet confirmed")
            print("\nverified" + (f" ({'; '.join(notes)})" if notes else ""))
        else:
            print("\nNOT verified (failed: " + ", ".join(failed) + ")")

    return _EXIT_OK if ok else _EXIT_FAILED


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trustnotch",
        description="Offline verifier for TrustNotch tamper-evident audit-log proofs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="verify a proof bundle")
    v.add_argument("bundle", help="path to a proof bundle JSON file")
    keys = v.add_mutually_exclusive_group()
    keys.add_argument(
        "--keys",
        metavar="PATH",
        help="pubkeys.json to verify against (default: keys bundled with trustnotch)",
    )
    keys.add_argument(
        "--offline",
        action="store_true",
        help="skip the receipt tier (no keys needed); verify inclusion + anchor only",
    )
    v.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "verify":
        return _cmd_verify(args)
    raise AssertionError(f"unhandled command: {args.command!r}")  # unreachable


if __name__ == "__main__":
    sys.exit(main())

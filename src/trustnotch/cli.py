"""Command-line interface for the TrustNotch verifier.

``trustnotch verify <bundle.json>`` verifies a proof bundle offline against the
trusted keys bundled with this package (or a directory you supply). The TrustNotch
server is never in the trust path.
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


def _load_keys(keys_path: str | None) -> dict[int, bytes]:
    """Bundled keys by default, or a pubkeys.json directory the caller supplies."""
    if keys_path is None:
        return load_bundled_pubkeys()
    return load_pubkeys(json.loads(Path(keys_path).read_text(encoding="utf-8")))


def _format_human(result: VerifyResult) -> str:
    lines = [
        f"receipt:            {result.receipt}",
        f"inclusion:          {result.inclusion}",
        f"anchor_structural:  {result.anchor_structural}",
    ]
    if result.reported_block_height is None:
        anchor = result.reported_status
    else:
        anchor = (
            f"{result.reported_status} "
            f"(block {result.reported_block_height}, "
            f"{result.reported_confirmations} confirmations)"
        )
    lines += ["", f"reported anchor:    {anchor}"]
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

    ok = result.inclusion is TierStatus.PASS if args.offline else result.receipt_and_inclusion_ok

    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(_format_human(result))
        if ok:
            print("\nverified" + (" (receipt skipped: --offline)" if args.offline else ""))
        else:
            print("\nNOT verified")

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

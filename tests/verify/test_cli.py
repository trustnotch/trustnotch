"""Tests for the trustnotch verify CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from trustnotch.cli import main

FIXTURE_DIR = Path(__file__).parent.parent / "fixtures" / "proof"
FIXTURE_KEYS = FIXTURE_DIR / "pubkeys.fixture.json"


def _bundle_file(tmp_path: Path, fixture_name: str) -> Path:
    """Extract a fixture's proof bundle to a standalone file the CLI can read."""
    fx = json.loads((FIXTURE_DIR / f"{fixture_name}.json").read_text())
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(fx["bundle"]))
    return path


def test_production_bundle_default_keys_verifies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # production_final is signed by the real key id 1 — the bundled default.
    bundle = _bundle_file(tmp_path, "production_final")
    code = main(["verify", str(bundle)])
    out = capsys.readouterr().out
    assert code == 0
    assert "verified" in out
    assert "NOT verified" not in out


def test_keys_override_verifies(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # multi_interior is signed by the fixture key, supplied via --keys.
    bundle = _bundle_file(tmp_path, "multi_interior")
    code = main(["verify", str(bundle), "--keys", str(FIXTURE_KEYS)])
    assert code == 0
    assert "NOT verified" not in capsys.readouterr().out


def test_bad_receipt_exits_failed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle = _bundle_file(tmp_path, "neg_bad_receipt")
    code = main(["verify", str(bundle), "--keys", str(FIXTURE_KEYS)])
    assert code == 1
    assert "NOT verified" in capsys.readouterr().out


def test_offline_skips_receipt_keeps_inclusion(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = _bundle_file(tmp_path, "production_final")
    code = main(["verify", str(bundle), "--offline", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["receipt"] == "na"
    assert payload["inclusion"] == "pass"


def test_json_output_is_machine_readable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = _bundle_file(tmp_path, "production_final")
    code = main(["verify", str(bundle), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["receipt"] == "pass"
    assert payload["inclusion"] == "pass"
    assert "anchor_structural" in payload


def test_unparseable_file_exits_input_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "bad.json"
    path.write_text("not json at all")
    code = main(["verify", str(path)])
    assert code == 2
    assert "error" in capsys.readouterr().err


def test_valid_json_but_not_a_bundle_exits_input_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "empty.json"
    path.write_text("{}")
    code = main(["verify", str(path)])
    assert code == 2
    assert "error" in capsys.readouterr().err


def test_keys_and_offline_are_mutually_exclusive(tmp_path: Path) -> None:
    bundle = _bundle_file(tmp_path, "production_final")
    with pytest.raises(SystemExit) as exc:
        main(["verify", str(bundle), "--keys", str(FIXTURE_KEYS), "--offline"])
    assert exc.value.code == 2

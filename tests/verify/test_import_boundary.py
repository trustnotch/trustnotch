"""Enforce the verifier package's import isolation.

The standalone ``trustnotch`` package must not pull anything from the
TrustNotch server (``trustnotch_server.*``) or from heavy server-side
frameworks. The check runs in a fresh interpreter and asserts no forbidden
module appears in ``sys.modules`` after the package is imported.
"""

from __future__ import annotations

import json
import subprocess
import sys

FORBIDDEN_PREFIXES = (
    "sqlalchemy",
    "fastapi",
    "asyncpg",
    "alembic",
    "trustnotch_server",
)


def test_trustnotch_package_has_no_forbidden_imports() -> None:
    code = (
        "import sys, json\n"
        "import trustnotch  # noqa: F401\n"
        "import trustnotch.verify  # noqa: F401\n"
        "print(json.dumps(sorted(sys.modules)))\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    loaded = set(json.loads(proc.stdout.strip().splitlines()[-1]))
    leaked = sorted(
        m for m in loaded if any(m == p or m.startswith(p + ".") for p in FORBIDDEN_PREFIXES)
    )
    assert not leaked, f"trustnotch pulled in forbidden modules: {leaked}"

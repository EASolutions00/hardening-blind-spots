"""Start the TeLoS window (Module 5 of the form).

    .venv/Scripts/python.exe src/gui.py

The window and src/run.py call the same analysis with the same defaults, so they write the same report
(tests/test_upload.py checks it):
- the compensating-controls list in lab/knowledge, when it exists (remediation level 2);
- the repository's commit as the analyser version, with "(files changed since)" when src or lab changed.
The rule export is filled in when data/rules/wazuh-4.14.7 exists; the engineer can upload another one.
Reports are saved in Documents/TeLoS reports, one new folder per analysis.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from telos.gitinfo import code_version, describe  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


def defaults() -> tuple[Path | None, Path | None, str, Path]:
    """(rule export, compensating controls, analyser version, where reports go)."""
    rules = REPO / "data" / "rules" / "wazuh-4.14.7"
    controls = REPO / "lab" / "knowledge" / "compensating-controls.json"
    return (rules if rules.is_dir() else None, controls if controls.exists() else None,
            describe(*code_version(REPO)), Path.home() / "Documents" / "TeLoS reports")


if __name__ == "__main__":
    from telos.gui import main
    raise SystemExit(main(*defaults()))

"""What the window does, without the window: read an uploaded folder, sort its runs, run the analysis.

Kept apart from the Qt code (`gui.py`) so it can be tested without a screen, and so the window holds no
analysis logic at all. Written 2026-12-04 (Module 5; DECISIONS 2026-12-04).

**Upload.** The engineer uploads one folder. That folder, and every folder directly inside it, that holds a
run record (`counts.json` and `run_manifest.json`, written by the study's lab tool) is read. Each record states
its own phase (control, pre, post), its change and its settings hash. The window only reads those fields, so
the sorting is what the lab tool wrote, never a guess from folder names.

**One comparison = one change made with one set of settings.** The choices are the pairs (change, settings
hash) that have after runs. For a choice, a run can be used when it is a control run or a run before the change
with that settings hash, or an after run of that change with that hash. Every other run is listed with the
reason it is not used. The engineer can also leave out a run that could be used (the "Use" box), for example
an extra trial run: the method needs as many runs after the change as before it.

`pipeline.compare` checks all of this again and refuses runs that do not belong together, so this sorting cannot
make a wrong comparison, only a refused one.

**Same code as the command line.** `analyse_selection` calls `pipeline.compare` with the same arguments as
`src/run.py`, so the window and the command line write the same report (tested in tests/test_upload.py).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .pipeline import ComparisonOutput, compare

PHASE_NAMES = {"control": "Control", "pre": "Before", "post": "After"}


@dataclass(frozen=True)
class RunRecord:
    """The few fields of one run record that the window shows and sorts by."""
    folder: Path
    run_id: str
    phase: str | None
    change: str | None
    valid: bool
    params_hash: str
    problem: str | None = None          # set when the record cannot be read


def find_runs(folder: str | Path) -> list[RunRecord]:
    """Every run record in `folder` itself or one level below it, in folder-name order."""
    root = Path(folder)
    candidates = [root] + sorted((p for p in root.iterdir() if p.is_dir()), key=lambda p: p.name)
    runs = []
    for d in candidates:
        if not ((d / "run_manifest.json").is_file() and (d / "counts.json").is_file()):
            continue                                    # not a run record (reports, logs, scans)
        try:
            manifest = json.loads((d / "run_manifest.json").read_text(encoding="utf-8"))
            record = manifest.get("record", {})
            runs.append(RunRecord(folder=d, run_id=str(record.get("run_id") or d.name), phase=record.get("phase"),
                                  change=record.get("change_id"), valid=bool(record.get("valid", False)),
                                  params_hash=str(manifest.get("parameters_sha256", ""))))
        except (OSError, ValueError, AttributeError) as exc:
            runs.append(RunRecord(folder=d, run_id=d.name, phase=None, change=None, valid=False, params_hash="",
                                  problem=f"its record cannot be read ({type(exc).__name__})"))
    return runs


def choices(runs: list[RunRecord]) -> list[tuple[str, str]]:
    """The (change, settings hash) pairs that have after runs, in order: the comparisons the folder allows."""
    return sorted({(str(r.change), r.params_hash) for r in runs
                   if r.phase == "post" and r.change and r.problem is None})


def choice_label(change: str, settings: str) -> str:
    return f"{change}, settings {settings[:8]}"


@dataclass(frozen=True)
class Row:
    """One line of the window's table."""
    run: RunRecord
    use: str                 # "Control", "Before", "After" (with a note if voided), or "Not used: <reason>"
    eligible: bool           # it could be used in this comparison
    used: bool               # it is used: eligible and not left out by the engineer


@dataclass
class Selection:
    """One comparison: the run folders of each phase, and a row for every run found."""
    change: str
    settings: str
    control: list[Path] = field(default_factory=list)
    pre: list[Path] = field(default_factory=list)
    post: list[Path] = field(default_factory=list)
    rows: list[Row] = field(default_factory=list)

    def valid_counts(self) -> dict[str, int]:
        """Valid runs used per phase: what the method counts (voided runs are left out by the pipeline)."""
        return {p: sum(1 for row in self.rows if row.used and row.run.valid and row.run.phase == p)
                for p in PHASE_NAMES}


def select(runs: list[RunRecord], change: str, settings: str, left_out: frozenset[Path] = frozenset()) -> Selection:
    """Sort the runs for one comparison (rules in the module text). `left_out` are folders the engineer unticked."""
    sel = Selection(change=change, settings=settings)
    for r in runs:
        if r.problem is not None:
            reason = r.problem
        elif r.phase not in PHASE_NAMES:
            reason = "its record names no phase"
        elif r.phase == "post" and r.change != change:
            reason = f"after run of change {r.change}"
        elif r.params_hash != settings:
            reason = f"made with other settings ({r.params_hash[:8] or 'none'})"
        else:
            reason = None
        if reason is not None:
            sel.rows.append(Row(r, f"Not used: {reason}", eligible=False, used=False))
        elif r.folder in left_out:
            sel.rows.append(Row(r, "Not used: left out by the engineer", eligible=True, used=False))
        else:
            {"control": sel.control, "pre": sel.pre, "post": sel.post}[r.phase].append(r.folder)
            note = "" if r.valid else " (voided by the lab tool: the analysis leaves it out and names it)"
            sel.rows.append(Row(r, PHASE_NAMES[r.phase] + note, eligible=True, used=True))
    return sel


def report_folder(base: str | Path, change: str, now: datetime | None = None) -> Path:
    """A new folder for one analysis, so a later analysis never overwrites an earlier one."""
    now = now or datetime.now()
    return Path(base) / f"{change} {now:%Y-%m-%d %H%M%S}"


def analyse_selection(sel: Selection, rules_dir: str | Path, out_dir: str | Path, analyser_version: str,
                      controls_path: str | Path | None,
                      progress: Callable[[int, str], None] | None = None) -> ComparisonOutput:
    """Run the method on one selection: the same call as src/run.py, plus the progress report."""
    return compare([str(p) for p in sel.control], [str(p) for p in sel.pre], [str(p) for p in sel.post],
                   str(rules_dir), out_dir, 3, analyser_version=analyser_version,
                   controls_path=None if controls_path is None else str(controls_path), progress=progress)


def verdict_line(report: str) -> str:
    """The first line of the report's VERDICT section, for the window's headline."""
    lines = report.splitlines()
    try:
        start = lines.index("VERDICT")
    except ValueError:
        return ""
    for line in lines[start + 2:]:                  # skip the rule line under the heading
        if line.strip():
            return line.strip()
    return ""

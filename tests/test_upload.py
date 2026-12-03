"""Tests for upload.py: what the window does, without the window (Module 5, 2026-12-04).

    .venv/Scripts/python.exe -m pytest tests/test_upload.py -v
"""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

SRC = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(SRC))

import gui as launcher  # noqa: E402  (src/gui.py, the window's start script)
from telos.harness import parameters_hash  # noqa: E402
from telos.pipeline import STEPS  # noqa: E402
from telos.upload import (analyse_selection, choices, find_runs, report_folder, select,  # noqa: E402
                          verdict_line)

from test_impact import RULES  # noqa: E402
from test_pipeline import INJECTION, PARAMS, PROCESS, phases, write_run  # noqa: E402

H = parameters_hash(PARAMS)                         # the settings hash of every run phases() writes
OTHER = dict(PARAMS, window_s=900)                  # other settings, as the spike runs had


@pytest.fixture
def rules_dir(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "rules.xml").write_text(RULES, encoding="utf-8")
    return d


def uses(sel):
    return {row.run.run_id: row.use for row in sel.rows}


def test_only_folders_with_a_run_record_are_read(tmp_path):
    phases(tmp_path)
    (tmp_path / "logs").mkdir()                            # no record: skipped
    half = tmp_path / "half"
    half.mkdir()
    (half / "run_manifest.json").write_text("{}")         # no counts.json: skipped
    runs = find_runs(tmp_path)
    assert [r.run_id for r in runs] == [f"ctl-{i}" for i in range(5)] + [f"post-{i}" for i in range(3)] + \
        [f"pre-{i}" for i in range(3)]


def test_runs_are_sorted_by_the_phase_their_record_states(tmp_path):
    phases(tmp_path)
    sel = select(find_runs(tmp_path), "C3", H)
    assert [p.name for p in sel.control] == [f"ctl-{i}" for i in range(5)]
    assert [p.name for p in sel.pre] == [f"pre-{i}" for i in range(3)]
    assert [p.name for p in sel.post] == [f"post-{i}" for i in range(3)]
    assert all(row.used for row in sel.rows)
    assert sel.valid_counts() == {"control": 5, "pre": 3, "post": 3}


def test_a_change_made_with_two_settings_is_two_comparisons(tmp_path):
    """The real folder holds C3's evaluation runs and its spike runs, made with other settings."""
    phases(tmp_path)
    for i in range(3):
        write_run(tmp_path, f"spike-post-{i}", {PROCESS: 1}, {}, phase="post", change="C3", params=OTHER)
    write_run(tmp_path, "spike-ctl-0", {PROCESS: 1}, {}, phase="control", params=OTHER)
    runs = find_runs(tmp_path)
    assert choices(runs) == sorted([("C3", H), ("C3", parameters_hash(OTHER))])
    sel = select(runs, "C3", H)
    assert uses(sel)["spike-post-0"] == f"Not used: made with other settings ({parameters_hash(OTHER)[:8]})"
    assert uses(sel)["spike-ctl-0"].startswith("Not used: made with other settings")
    assert len(sel.control) == 5 and len(sel.post) == 3


def test_after_runs_of_another_change_are_not_used(tmp_path):
    phases(tmp_path)
    write_run(tmp_path, "post-K1-0", {PROCESS: 1}, {}, phase="post", change="K1")
    sel = select(find_runs(tmp_path), "C3", H)
    assert uses(sel)["post-K1-0"] == "Not used: after run of change K1"


def test_the_engineer_can_leave_out_an_extra_run(tmp_path):
    """The real K1 has 4 after runs (3 of the evaluation and a trial run) against 3 before."""
    phases(tmp_path)
    trial = write_run(tmp_path, "trial-C3-1", {PROCESS: 200}, {}, phase="post", change="C3")
    runs = find_runs(tmp_path)
    assert select(runs, "C3", H).valid_counts()["post"] == 4
    sel = select(runs, "C3", H, frozenset({trial}))
    assert uses(sel)["trial-C3-1"] == "Not used: left out by the engineer"
    assert sel.valid_counts()["post"] == 3 and trial not in sel.post


def test_a_voided_run_is_passed_on_and_marked(tmp_path):
    phases(tmp_path)
    write_run(tmp_path, "pre-void", {INJECTION: 40}, {}, valid=False)
    sel = select(find_runs(tmp_path), "C3", H)
    assert any(p.name == "pre-void" for p in sel.pre)       # the pipeline leaves it out and names it
    assert uses(sel)["pre-void"].startswith("Before (voided")
    assert sel.valid_counts()["pre"] == 3                   # voided runs do not count


def test_an_unreadable_record_is_listed_with_the_reason(tmp_path):
    phases(tmp_path)
    bad = tmp_path / "broken"
    bad.mkdir()
    (bad / "counts.json").write_text("{}")
    (bad / "run_manifest.json").write_text("{not json")
    assert uses(select(find_runs(tmp_path), "C3", H))["broken"] == \
        "Not used: its record cannot be read (JSONDecodeError)"


def test_each_analysis_gets_its_own_report_folder(tmp_path):
    assert report_folder(tmp_path, "K1", datetime(2026, 12, 4, 9, 5, 7)) == tmp_path / "K1 2026-12-04 090507"


def test_the_verdict_line_is_the_first_line_of_the_verdict():
    report = "Change: K1\n\n====\nVERDICT\n====\n\n  BLIND SPOTS FOUND: 1\n  top: x\n"
    assert verdict_line(report) == "BLIND SPOTS FOUND: 1"
    assert verdict_line("no verdict here") == ""


def test_progress_names_the_five_steps_in_order(tmp_path, rules_dir):
    phases(tmp_path)
    seen = []
    analyse_selection(select(find_runs(tmp_path), "C3", H), rules_dir, tmp_path / "out", "test", None,
                      progress=lambda n, name: seen.append((n, name)))
    assert seen == list(enumerate(STEPS, start=1))


def test_the_window_and_the_command_line_write_the_same_files(tmp_path, rules_dir):
    """Every measurement comes from the same code: the form says so, and this checks it, byte for byte."""
    phases(tmp_path)
    sel = select(find_runs(tmp_path), "C3", H)
    cli = [sys.executable, str(SRC / "run.py"), "--control", *map(str, sel.control), "--pre", *map(str, sel.pre),
           "--post", *map(str, sel.post), "--rules", str(rules_dir), "--out", str(tmp_path / "cli")]
    done = subprocess.run(cli, capture_output=True, text=True)       # run.py's own defaults
    assert done.returncode == 0, done.stderr
    _, controls, version, _ = launcher.defaults()                    # the window's defaults (src/gui.py)
    analyse_selection(sel, rules_dir, tmp_path / "gui", version, controls)
    for name in ("report.txt", "findings.json", "comparison.csv", "navigator_layer.json"):
        assert (tmp_path / "gui" / name).read_bytes() == (tmp_path / "cli" / name).read_bytes(), name

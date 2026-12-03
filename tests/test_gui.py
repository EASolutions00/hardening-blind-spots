"""Tests for the window (Module 5, 2026-12-04). Qt draws off screen here ("offscreen"), so no window opens.

    .venv/Scripts/python.exe -m pytest tests/test_gui.py -v

They drive the window the way the engineer does: upload, pick the change, run, read the verdict.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")       # before Qt starts
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from telos.gui import MainWindow  # noqa: E402
from telos.harness import parameters_hash  # noqa: E402

from test_impact import RULES  # noqa: E402
from test_pipeline import PARAMS, PROCESS, phases, write_run  # noqa: E402

H = parameters_hash(PARAMS)


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def rules_dir(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "rules.xml").write_text(RULES, encoding="utf-8")
    return d


def window(tmp_path, rules_dir):
    return MainWindow(rules_dir, None, "test", tmp_path / "reports")


def wait_for_analysis(app, w, seconds=60):
    end = time.monotonic() + seconds
    while w.thread is not None and time.monotonic() < end:
        app.processEvents()
        time.sleep(0.01)
    app.processEvents()
    assert w.thread is None, "the analysis did not finish"


def test_run_analysis_waits_for_an_upload(app, tmp_path, rules_dir):
    w = window(tmp_path, rules_dir)
    assert not w.run_button.isEnabled()


def test_upload_lists_every_run_and_offers_the_comparison(app, tmp_path, rules_dir):
    phases(tmp_path)
    w = window(tmp_path, rules_dir)
    w.load_runs(tmp_path)
    assert w.table.rowCount() == 11
    assert [w.change_box.itemText(i) for i in range(w.change_box.count())] == [f"C3, settings {H[:8]}"]
    assert w.run_button.isEnabled()
    assert "5 control, 3 before the change, 3 after it" in w.counts_label.text()


def test_unticking_a_run_leaves_it_out(app, tmp_path, rules_dir):
    phases(tmp_path)
    write_run(tmp_path, "trial-C3-1", {PROCESS: 200}, {}, phase="post", change="C3")
    w = window(tmp_path, rules_dir)
    w.load_runs(tmp_path)
    assert "Now 3 before and 4 after: untick the extra runs." in w.counts_label.text()
    n = next(i for i, row in enumerate(w.rows) if row.run.run_id == "trial-C3-1")
    w.table.item(n, 0).setCheckState(Qt.CheckState.Unchecked)       # what a click on the box does
    app.processEvents()
    assert len(w.selection.post) == 3
    assert "untick" not in w.counts_label.text()
    n = next(i for i, row in enumerate(w.rows) if row.run.run_id == "trial-C3-1")
    assert w.table.item(n, 5).text() == "Not used: left out by the engineer"


def test_the_whole_window_runs_the_analysis_and_shows_the_report(app, tmp_path, rules_dir):
    phases(tmp_path)
    w = window(tmp_path, rules_dir)
    w.load_runs(tmp_path)
    w.run_analysis()
    assert not w.run_button.isEnabled()                    # no second analysis while one runs
    wait_for_analysis(app, w)
    assert w.verdict.text() == "BLIND SPOTS FOUND: 1"
    assert w.progress.value() == 5
    assert "VERDICT" in w.report.toPlainText()
    assert sorted(p.name for p in w.out_dir.iterdir()) == ["comparison.csv", "findings.json",
                                                           "navigator_layer.json", "report.txt"]
    assert w.open_button.isEnabled() and w.run_button.isEnabled()


def test_a_refused_comparison_shows_the_reason_and_reports_nothing(app, tmp_path, rules_dir, monkeypatch):
    control, pre, post = phases(tmp_path)
    for d in post[1:]:                                     # leave 1 after run: the analysis needs 3
        for f in d.iterdir():
            f.unlink()
        d.rmdir()
    shown = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a: shown.append(a[2]))
    w = window(tmp_path, rules_dir)
    w.load_runs(tmp_path)
    w.run_analysis()
    wait_for_analysis(app, w)
    assert w.verdict.text() == "Not analysed"
    assert shown and "post has 1 valid runs, needs 3" in shown[0]
    assert not w.open_button.isEnabled()

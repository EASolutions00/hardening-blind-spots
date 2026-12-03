"""Module 5: the window. Upload, Run Analysis, a progress display, the report and the exports.

Built 2026-12-04 with PySide6 (Qt for Python), the toolkit I chose (DECISIONS 2026-12-04).
Started by `src/gui.py`. The window holds no analysis logic: it calls `upload.py`, which calls the same
`pipeline.compare` as the command line.

What the engineer does, top to bottom (the steps of Figure 2):
1. **Upload run records:** pick the folder exported from the lab tool. The table lists every run found and
   how it is used (`upload.select`). Pick the comparison: a change and the settings its runs were made with.
   Untick a run to leave it out, for example an extra trial run.
2. **Upload rule files:** pick the rule export of the SIEM the runs were captured with.
3. **Run Analysis:** the analysis runs in a second thread, so the window stays responsive, and the progress
   bar moves through the form's five steps (`pipeline.STEPS`).
4. **Read the report:** the verdict as a headline, the full report below it, and a button that opens the
   folder holding the report and the three exports (CSV, JSON, ATT&CK Navigator layer).

Qt terms, in plain words:
- A **widget** is anything on screen: a button, a label, a table.
- A **layout** places widgets in rows or columns and resizes them with the window.
- A **signal** is a message an object sends ("the button was clicked"); a **slot** is the function that
  receives it. `button.clicked.connect(f)` means: when clicked, call f.
- **QThread** runs work beside the window. The work never touches a widget; it only sends signals, and Qt
  delivers them to the window's own thread. That is the safe way to update a window from other work.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (QApplication, QComboBox, QFileDialog, QGroupBox, QHBoxLayout, QHeaderView, QLabel,
                               QMainWindow, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSplitter,
                               QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from .pipeline import STEPS, ComparisonOutput, PipelineError
from .upload import (Row, RunRecord, Selection, analyse_selection, choice_label, choices, find_runs, report_folder,
                     select, verdict_line)

TITLE = "TeLoS: detecting security blind spots after a hardening change"
PHASE_TEXT = {"control": "control", "pre": "before the change", "post": "after the change"}
PHASE_ORDER = {"control": 0, "pre": 1, "post": 2}
COLUMNS = ["Use", "Run", "Phase in its record", "Change", "Settings", "Used in this comparison"]


class AnalysisThread(QThread):
    """Runs one analysis beside the window and reports through three signals."""

    step = Signal(int, str)            # (step number 1 to 5, step name), as each step starts
    succeeded = Signal(object)         # the ComparisonOutput
    failed = Signal(str)               # a message for the engineer

    def __init__(self, selection: Selection, rules_dir: Path, out_dir: Path, analyser_version: str,
                 controls_path: Path | None):
        super().__init__()
        self.args = (selection, rules_dir, out_dir, analyser_version, controls_path)

    def run(self) -> None:             # runs in the second thread
        try:
            out = analyse_selection(*self.args, progress=self.step.emit)
        except PipelineError as exc:   # the runs cannot be compared: the pipeline says why
            self.failed.emit(f"The runs cannot be compared.\n\n{exc}")
        except Exception as exc:       # anything else: show it, never lose it
            self.failed.emit(f"The analysis stopped with an unexpected error.\n\n{type(exc).__name__}: {exc}")
        else:
            self.succeeded.emit(out)


class MainWindow(QMainWindow):
    def __init__(self, rules_dir: Path | None, controls_path: Path | None, analyser_version: str,
                 reports_base: Path):
        super().__init__()
        self.setWindowTitle(TITLE)
        self.resize(1150, 880)
        self.runs: list[RunRecord] = []
        self.choice_list: list[tuple[str, str]] = []
        self.left_out: set[Path] = set()
        self.rows: list[Row] = []
        self.selection: Selection | None = None
        self.rules_dir = rules_dir
        self.controls_path = controls_path
        self.analyser_version = analyser_version
        self.reports_base = reports_base
        self.out_dir: Path | None = None
        self.thread: AnalysisThread | None = None

        # 1. Upload run records ------------------------------------------------------------------------------
        self.upload_button = QPushButton("1. Upload run records...")
        self.upload_button.clicked.connect(self.choose_runs)
        self.runs_label = QLabel("No folder uploaded yet.")
        self.change_box = QComboBox()
        self.change_box.setMinimumContentsLength(22)
        self.change_box.currentIndexChanged.connect(self.choice_changed)
        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        header = self.table.horizontalHeader()
        for c in range(4):                              # Use, Run, Phase, Change: as wide as their text
            header.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(4, 100)                    # 8 hash characters; "fit to text" cut them on 2026-12-04
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.table.setMinimumHeight(300)                # about 9 runs; a real folder can hold 50
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.itemChanged.connect(self.use_box_changed)
        self.counts_label = QLabel("")
        self.counts_label.setWordWrap(True)

        row1 = QHBoxLayout()
        row1.addWidget(self.upload_button)
        row1.addWidget(self.runs_label, 1)
        row1.addWidget(QLabel("Comparison:"))
        row1.addWidget(self.change_box)

        # 2. Upload rule files, and where the reports go ------------------------------------------------------------
        self.rules_button = QPushButton("2. Upload rule files...")
        self.rules_button.clicked.connect(self.choose_rules)
        self.rules_label = QLabel(str(rules_dir) if rules_dir else "No rule export uploaded yet.")
        row2 = QHBoxLayout()
        row2.addWidget(self.rules_button)
        row2.addWidget(self.rules_label, 1)

        self.reports_button = QPushButton("Change...")
        self.reports_button.clicked.connect(self.choose_reports_base)
        self.reports_label = QLabel(str(reports_base))
        row3 = QHBoxLayout()
        row3.addWidget(QLabel("Reports are saved in:"))
        row3.addWidget(self.reports_label, 1)
        row3.addWidget(self.reports_button)

        inputs = QGroupBox("Inputs")
        box = QVBoxLayout(inputs)
        box.addLayout(row1)
        box.addWidget(self.table)
        box.addWidget(self.counts_label)
        box.addLayout(row2)
        box.addLayout(row3)

        # 3. Run Analysis and the progress ----------------------------------------------------------------------
        self.run_button = QPushButton("3. Run Analysis")
        self.run_button.clicked.connect(self.run_analysis)
        self.progress = QProgressBar()
        self.progress.setRange(0, len(STEPS))
        self.progress.setValue(0)
        self.progress.setFormat(f"%v of {len(STEPS)} steps")
        self.step_label = QLabel("Upload the run records and the rule files, then run the analysis.")
        row4 = QHBoxLayout()
        row4.addWidget(self.run_button)
        row4.addWidget(self.progress, 1)

        # 4. The report ----------------------------------------------------------------------------------------
        self.verdict = QLabel("")
        bold = QFont()
        bold.setPointSize(12)
        bold.setBold(True)
        self.verdict.setFont(bold)
        self.verdict.setWordWrap(True)
        self.report = QPlainTextEdit()
        self.report.setReadOnly(True)
        self.report.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.report.setFont(QFont("Consolas", 10))
        self.open_button = QPushButton("Open the report folder (report, CSV, JSON, Navigator layer)")
        self.open_button.clicked.connect(self.open_reports)
        self.open_button.setEnabled(False)

        result = QGroupBox("Report")
        rbox = QVBoxLayout(result)
        rbox.addWidget(self.verdict)
        rbox.addWidget(self.report, 1)
        rbox.addWidget(self.open_button)

        top = QWidget()
        tbox = QVBoxLayout(top)
        tbox.setContentsMargins(0, 0, 0, 0)
        tbox.addWidget(inputs)
        tbox.addLayout(row4)
        tbox.addWidget(self.step_label)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(top)
        split.addWidget(result)
        split.setStretchFactor(1, 1)
        split.setSizes([560, 320])                      # the inputs need the room first; drag the bar to change it
        self.setCentralWidget(split)
        self.update_run_button()

    # ---- the engineer's inputs -------------------------------------------------------------------------------------

    def choose_runs(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Upload run records: choose the exported folder")
        if folder:
            self.load_runs(Path(folder))

    def load_runs(self, folder: Path) -> None:
        """Read the folder and fill the comparison list. Separate from choose_runs so tests can call it."""
        self.runs = find_runs(folder)
        self.choice_list = choices(self.runs)
        self.left_out = set()
        self.runs_label.setText(f"{folder}   ({len(self.runs)} run records found)")
        self.change_box.blockSignals(True)
        self.change_box.clear()
        self.change_box.addItems([choice_label(*c) for c in self.choice_list])
        self.change_box.blockSignals(False)
        self.refresh()

    def choose_comparison(self, change: str, settings: str) -> None:
        """Pick a comparison by its change and settings hash (or the hash's first 8 characters)."""
        for i, (c, s) in enumerate(self.choice_list):
            if c == change and s.startswith(settings):
                self.change_box.setCurrentIndex(i)
                return
        raise ValueError(f"no comparison {change}, settings {settings}")

    def choice_changed(self, _index: int) -> None:
        self.left_out = set()                       # a new comparison starts with every possible run ticked
        self.refresh()

    def use_box_changed(self, item: QTableWidgetItem) -> None:
        if item.column() != 0 or not (0 <= item.row() < len(self.rows)) or not self.rows[item.row()].eligible:
            return
        folder = self.rows[item.row()].run.folder
        if item.checkState() == Qt.CheckState.Checked:
            self.left_out.discard(folder)
        else:
            self.left_out.add(folder)
        QTimer.singleShot(0, self.refresh)          # rebuild the table after Qt has finished with this click

    def refresh(self) -> None:
        """Sort the runs for the chosen comparison and redraw the table and the counts."""
        i = self.change_box.currentIndex()
        if 0 <= i < len(self.choice_list):
            change, settings = self.choice_list[i]
            self.selection = select(self.runs, change, settings, frozenset(self.left_out))
            rows = self.selection.rows
        else:
            self.selection = None
            rows = [Row(r, "Not used: the folder has no after run", False, False) for r in self.runs]
        # Display order only: the runs in use first (control, before, after), then those the engineer left out,
        # then the rest. Within each group the folder order stays (a stable sort).
        self.rows = sorted(rows, key=lambda row: (0 if row.used else 1 if row.eligible else 2,
                                                  PHASE_ORDER.get(row.run.phase, 3)))
        self.table.blockSignals(True)
        self.table.setRowCount(len(self.rows))
        for n, row in enumerate(self.rows):
            use = QTableWidgetItem()
            if row.eligible:
                use.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
                use.setCheckState(Qt.CheckState.Checked if row.used else Qt.CheckState.Unchecked)
            else:
                use.setFlags(Qt.ItemFlag.NoItemFlags)
            self.table.setItem(n, 0, use)
            r = row.run
            for j, text in enumerate([r.run_id, PHASE_TEXT.get(r.phase, "none"), r.change or "", r.params_hash[:8],
                                      row.use], start=1):
                item = QTableWidgetItem(text)
                if not row.used:
                    item.setForeground(Qt.GlobalColor.gray)
                self.table.setItem(n, j, item)
        self.table.blockSignals(False)
        self.show_counts()
        self.update_run_button()

    def show_counts(self) -> None:
        if self.selection is None:
            self.counts_label.setText("No after runs found: the folder must hold the run records of a change.")
            self.counts_label.setStyleSheet("")
            return
        c = self.selection.valid_counts()
        text = (f"{choice_label(self.selection.change, self.selection.settings)}: valid runs used: "
                f"{c['control']} control, {c['pre']} before the change, {c['post']} after it. The method needs at "
                "least 3 of each, and as many after as before.")
        if c["pre"] != c["post"]:
            text += f" Now {c['pre']} before and {c['post']} after: untick the extra runs."
        self.counts_label.setText(text)
        self.counts_label.setStyleSheet("color: #b35900;" if c["pre"] != c["post"] else "")

    def choose_rules(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Upload rule files: choose the SIEM's rule export")
        if folder:
            self.rules_dir = Path(folder)
            self.rules_label.setText(folder)
            self.update_run_button()

    def choose_reports_base(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose where reports are saved", str(self.reports_base))
        if folder:
            self.reports_base = Path(folder)
            self.reports_label.setText(folder)

    def update_run_button(self) -> None:
        ready = bool(self.selection and self.selection.post and self.rules_dir) and self.thread is None
        self.run_button.setEnabled(ready)

    # ---- the analysis -------------------------------------------------------------------------------------------------

    def run_analysis(self) -> None:
        assert self.selection is not None and self.rules_dir is not None
        self.out_dir = report_folder(self.reports_base, self.selection.change)
        self.thread = AnalysisThread(self.selection, self.rules_dir, self.out_dir, self.analyser_version,
                                     self.controls_path)
        self.thread.step.connect(self.show_step)
        self.thread.succeeded.connect(self.show_report)
        self.thread.failed.connect(self.show_error)
        self.thread.finished.connect(self.analysis_ended)
        for w in (self.upload_button, self.rules_button, self.reports_button, self.change_box, self.table,
                  self.open_button):
            w.setEnabled(False)
        self.verdict.setText("")
        self.report.setPlainText("")
        self.progress.setValue(0)
        self.update_run_button()
        self.thread.start()

    def show_step(self, n: int, name: str) -> None:
        self.progress.setValue(n - 1)
        self.step_label.setText(f"Step {n} of {len(STEPS)}: {name}...")

    def show_report(self, out: ComparisonOutput) -> None:
        self.progress.setValue(len(STEPS))
        text = out.files["report"].read_text(encoding="utf-8")
        self.report.setPlainText(text)
        self.verdict.setText(verdict_line(text))
        self.step_label.setText(f"Done. The report and the three exports are in: {self.out_dir}")
        self.open_button.setEnabled(True)

    def show_error(self, message: str) -> None:
        self.step_label.setText("The analysis did not finish. Nothing was reported.")
        self.verdict.setText("Not analysed")
        self.report.setPlainText(message)
        QMessageBox.warning(self, TITLE, message)

    def analysis_ended(self) -> None:
        if self.thread is not None:
            self.thread.wait()                      # the thread has ended; wait() makes sure before it is dropped
        self.thread = None
        for w in (self.upload_button, self.rules_button, self.reports_button, self.change_box, self.table):
            w.setEnabled(True)
        self.update_run_button()

    def open_reports(self) -> None:
        if self.out_dir is not None and self.out_dir.is_dir():
            os.startfile(self.out_dir)              # Windows: open the folder in File Explorer


def main(rules_dir: Path | None, controls_path: Path | None, analyser_version: str, reports_base: Path) -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    window = MainWindow(rules_dir, controls_path, analyser_version, reports_base)
    window.show()
    return app.exec()

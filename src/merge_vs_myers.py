"""Myers against two-way merge on the same data: same answer? how much time and memory?

    .venv/Scripts/python.exe src/merge_vs_myers.py --summary data/summaries/eval-2026-11-26/merge-vs-myers.txt

Why. On sorted lists Myers gives the same per-key losses and gains as subtracting the counts (myers.py checks this on
every comparison). Outside reviews asked what Myers adds, and suggested a two-way merge of the sorted count tables
(the MERGE step of merge sort) as the algorithm that fits the data. The note to the adviser (2026-12-04) promises this
test either way: run both on the same data, check that the answers match, and measure time and memory.

What is compared, for each of the 6 evaluation cases (the 3 before runs joined against the case's 3 after runs, as
the pipeline's step 3 does):
- Myers:          from the two count tables, write one entry per event, sort each list by merge sort, run Myers,
                  and count the deletions and insertions per key (myers.event_list, myers.diff).
- two-way merge:  from the same two count tables, sort the keys and walk them together once (merge.two_way_merge).
Both start from the count tables, so both include their own sorting.

Time: the median of several repeats (time.perf_counter). Memory: the peak of new memory during one call
(tracemalloc), measured in a separate call, because tracemalloc slows the code down. Times depend on the machine,
so the summary records it; the ratio between the two is the point, not the milliseconds.

It reads data/runs and writes nothing except the --summary file. It stops if the two answers differ in any case.
Chosen after the runs, like the other checks in EXPECTED-RESULTS section 7: a check, not a result fixed in advance.
"""

from __future__ import annotations

import argparse
import platform
import statistics
import sys
import time
import tracemalloc
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from telos.merge import two_way_merge  # noqa: E402
from telos.myers import DELETE, INSERT, diff, event_list, joined  # noqa: E402
from telos.pipeline import load_run  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
RUNS = REPO / "data" / "runs"
CASES = ("C1", "C3", "C5", "K1", "K2", "K3")
PRE = [f"eval-pre-{i}" for i in range(1, 4)]
MYERS_REPEATS = 7
MERGE_REPEATS = 7
MERGE_CALLS = 200            # the merge is fast, so each timing covers many calls


def myers_path(before: dict[str, int], after: dict[str, int]) -> tuple[dict, dict, int]:
    """Myers from the count tables: expand to one entry per event, sort, diff, count per key."""
    a, b = event_list(before), event_list(after)
    ops, d = diff(a, b)
    deleted = Counter(item for op, item in ops if op == DELETE)
    inserted = Counter(item for op, item in ops if op == INSERT)
    return dict(deleted), dict(inserted), d


def merge_path(before: dict[str, int], after: dict[str, int]) -> tuple[dict, dict, int]:
    r = two_way_merge(before, after)
    return r.deleted, r.inserted, r.d


def seconds(fn, before, after, repeats: int, calls: int) -> float:
    """Median time of one call, in seconds."""
    samples = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        for _ in range(calls):
            fn(before, after)
        samples.append((time.perf_counter() - t0) / calls)
    return statistics.median(samples)


def peak_bytes(fn, before, after) -> int:
    tracemalloc.start()
    fn(before, after)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return peak


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--summary", type=Path, help="write the table to this file")
    args = ap.parse_args()

    before = joined([load_run(RUNS / r).counts for r in PRE])
    lines = [
        "Myers against two-way merge, on the 6 evaluation cases (src/merge_vs_myers.py)",
        f"run {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}; Python {platform.python_version()}; "
        f"{platform.system()} {platform.release()}; {platform.processor() or platform.machine()}",
        f"time: median of {MYERS_REPEATS} repeats (merge: {MERGE_CALLS} calls per repeat); "
        "memory: peak new memory in one call (tracemalloc)",
        "",
        f"{'case':<5}{'events before':>14}{'events after':>13}{'keys':>6}{'D':>6}{'same answer':>13}"
        f"{'Myers ms':>11}{'merge ms':>11}{'times faster':>14}{'Myers KB':>11}{'merge KB':>10}",
    ]
    all_same = True
    for case in CASES:
        after = joined([load_run(RUNS / f"eval-post-{case}-{i}").counts for i in range(1, 4)])
        m, w = myers_path(before, after), merge_path(before, after)
        same = m == w
        all_same &= same
        t_m = seconds(myers_path, before, after, MYERS_REPEATS, 1)
        t_w = seconds(merge_path, before, after, MERGE_REPEATS, MERGE_CALLS)
        mem_m, mem_w = peak_bytes(myers_path, before, after), peak_bytes(merge_path, before, after)
        keys = len(set(before) | set(after))
        lines.append(f"{case:<5}{sum(before.values()):>14,}{sum(after.values()):>13,}{keys:>6}{m[2]:>6}"
                     f"{'yes' if same else 'NO':>13}{t_m * 1e3:>11.2f}{t_w * 1e3:>11.3f}{t_m / t_w:>14,.0f}"
                     f"{mem_m / 1024:>11,.0f}{mem_w / 1024:>10,.1f}")
    lines += ["", "same answer: the deleted events per key, the inserted events per key, and D are all equal.",
              "D is the size of the change: all lost events plus all new events."]
    text = "\n".join(lines) + "\n"
    print(text, end="")
    if args.summary:
        args.summary.write_text(text, encoding="utf-8")
    if not all_same:
        print("STOP: the two algorithms gave different answers", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

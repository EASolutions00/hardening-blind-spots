"""Tests for the two-way merge (src/telos/merge.py), the alternative to Myers for the comparison step.

    .venv/Scripts/python.exe -m pytest tests -v
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from telos.merge import two_way_merge
from telos.myers import compare_counts


def test_a_drop_from_100_to_70_is_a_loss_of_30():
    """The example in the note to the adviser."""
    r = two_way_merge({"A": 100}, {"A": 70})
    assert r.deleted == {"A": 30} and r.inserted == {} and r.d == 30


def test_keys_only_before_only_after_and_in_both():
    before = {"Sysmon-10[GrantedAccess=other]": 44, "Sysmon-1[Image]": 40, "Security-4624[LogonType=10]": 2}
    after = {"Sysmon-1[Image]": 43, "Security-4624[LogonType=10]": 2, "Security-5379[]": 5}
    r = two_way_merge(before, after)
    assert r.deleted == {"Sysmon-10[GrantedAccess=other]": 44}
    assert r.inserted == {"Sysmon-1[Image]": 3, "Security-5379[]": 5}
    assert r.d == 52


def test_empty_tables_and_zero_counts():
    assert two_way_merge({}, {}).d == 0
    assert two_way_merge({"A": 0}, {}).deleted == {}
    assert two_way_merge({}, {"B": 2}).inserted == {"B": 2}


def test_it_gives_exactly_what_myers_gives_on_random_tables():
    """Same losses, same gains and the same D as Myers on the sorted event lists."""
    rng = random.Random(2026)
    for _ in range(300):
        keys = [f"K{i}" for i in range(rng.randint(0, 8))]
        before = {k: rng.randint(0, 6) for k in keys if rng.random() < 0.8}
        after = {k: rng.randint(0, 6) for k in keys if rng.random() < 0.8}
        m, w = compare_counts(before, after), two_way_merge(before, after)
        assert (w.deleted, w.inserted, w.d) == (m.deleted, m.inserted, m.d)

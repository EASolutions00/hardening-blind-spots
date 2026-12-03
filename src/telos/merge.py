"""Two-way merge: compare two count tables by walking their sorted keys together.

Cormen, T. H., Leiserson, C. E., Rivest, R. L., and Stein, C. (2022). Introduction to Algorithms, 4th ed. MIT Press.
Section 2.3: the MERGE step of merge sort.

The comparison step needs, for each event key, how many events were lost and how many are new. On sorted lists
Myers' algorithm gives exactly that (myers.py, `matches_count_subtraction`). This module gets the same answer from the
count tables themselves, without writing out one list entry per event:

1. Sort the keys of each table (merge sort, as myers.py does for the event lists).
2. Walk down both key lists at once, like the MERGE step of merge sort:
   - a key in both tables: its count before minus its count after is a loss if positive, a gain if negative;
   - a key only before: all its events were lost;
   - a key only after: all its events are new.
3. D, the size of the change, is the sum of all losses and gains. It equals Myers' edit distance on the sorted lists.

It does one pass over the keys after sorting them, so its work grows with the number of keys (35 or 36 in the
evaluation), not with the number of events (about 2,100 per phase) or with D.

Added 2026-12-04 to compare it with Myers on the same data (src/merge_vs_myers.py). The pipeline still runs Myers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from .myers import merge_sort


@dataclass
class MergeResult:
    """The same fields as myers.MyersResult's comparison part."""
    d: int
    deleted: dict[str, int] = field(default_factory=dict)
    inserted: dict[str, int] = field(default_factory=dict)


def two_way_merge(before: Mapping[str, int], after: Mapping[str, int]) -> MergeResult:
    """Per-key losses and gains between two count tables, by one merge pass over their sorted keys."""
    a_keys = merge_sort([k for k, n in before.items() if int(n) > 0])
    b_keys = merge_sort([k for k, n in after.items() if int(n) > 0])
    deleted: dict[str, int] = {}
    inserted: dict[str, int] = {}
    i = j = 0
    while i < len(a_keys) and j < len(b_keys):
        ka, kb = a_keys[i], b_keys[j]
        if ka == kb:                                    # in both tables: subtract
            change = int(before[ka]) - int(after[kb])
            if change > 0:
                deleted[ka] = change
            elif change < 0:
                inserted[kb] = -change
            i += 1
            j += 1
        elif ka < kb:                                   # only before: every event lost
            deleted[ka] = int(before[ka])
            i += 1
        else:                                           # only after: every event new
            inserted[kb] = int(after[kb])
            j += 1
    for ka in a_keys[i:]:
        deleted[ka] = int(before[ka])
    for kb in b_keys[j:]:
        inserted[kb] = int(after[kb])
    return MergeResult(d=sum(deleted.values()) + sum(inserted.values()), deleted=deleted, inserted=inserted)

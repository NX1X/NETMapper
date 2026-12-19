"""changepoint.py - Penalized change-point detection (PELT, RBF kernel cost).

Used by ``anomaly.score_changepoint`` to find level changes in per-switch
daily alert-rate series.

Algorithm
---------
PELT (Pruned Exact Linear Time) from Killick, Fearnhead and Eckley (2012),
"Optimal detection of changepoints with a linear computational cost",
Journal of the American Statistical Association 107(500), 1590-1598.

PELT finds the segmentation that minimizes the sum of segment costs plus
``pen`` per segment.  It prunes a candidate start ``t`` once the best cost
of a segmentation that ends at ``t`` can no longer win, by a margin of
``pen``, against the best segmentation found so far.

Cost
----
Kernel mean-change cost with a Gaussian (RBF) kernel.  For the segment
``[a, b)`` with Gram matrix ``K``::

    cost(a, b) = sum_i K[i, i] - (1 / (b - a)) * sum_{i, j} K[i, j]

The kernel is ``K[i, j] = exp(-gamma * ||x_i - x_j||^2)``.  ``gamma`` is
``1 / median`` of the pairwise squared distances (the median heuristic), or
1.0 when that median is 0.  The scaled distances are clipped to
``[0.01, 100]`` before the exponential.

Parity with ruptures
--------------------
This is an independent implementation, written for this project.  Its
output was checked against ``ruptures.Pelt(model="rbf")`` from ruptures
1.1.10 (BSD-2-Clause, https://github.com/deepcharles/ruptures): the
breakpoint lists are identical on the fixture set in
``tests/fixtures/changepoint/pelt_rbf_parity.json``.  To keep them
identical, the code follows the same numeric steps (scipy ``pdist`` for
the distances, numpy sums for the segment cost, Python ``sum`` over the
segment costs in left-to-right order, first minimum wins on a tie) and the
same candidate grid for ``min_size`` and ``jump``.

One detail of ruptures is kept on purpose: when a candidate start has no
stored segmentation yet, ruptures skips it but still pairs the remaining
candidates with the computed totals in list order during pruning.  The
pruning step here does the same, so the results do not drift apart.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

import numpy as np
from scipy.spatial.distance import pdist, squareform

# The RBF cost is defined for segments of one sample or more.
_COST_MIN_SIZE = 1


def _rbf_gram(signal: np.ndarray) -> np.ndarray:
    """Return the RBF Gram matrix of ``signal`` (shape ``(n, d)``)."""
    dists = pdist(signal, metric="sqeuclidean")
    if dists.size == 0:
        # One sample: no pairs, the Gram matrix is [[1.0]].
        return np.ones((1, 1))
    gamma = 1.0
    median = np.median(dists)
    if median != 0:
        gamma = 1 / median
    dists *= gamma
    # Clip to avoid exponential under/overflow; the diagonal stays at 0.
    np.clip(dists, 1e-2, 1e2, dists)
    return np.exp(squareform(-dists))


def _segment_cost(gram: np.ndarray, start: int, end: int):
    """Kernel mean-change cost of ``signal[start:end]``."""
    block = gram[start:end, start:end]
    value = np.diagonal(block).sum()
    value -= block.sum() / (end - start)
    return value


def pelt_rbf(
    signal,
    pen: float,
    *,
    min_size: int = 2,
    jump: int = 5,
) -> List[int]:
    """Detect change-points with PELT and the RBF kernel cost.

    Args:
        signal:   Finite numeric series, shape ``(n,)`` or ``(n, d)``.
        pen:      Penalty per added segment.  Higher values find fewer
                  change-points.
        min_size: Minimum segment length.  Values below 1 count as 1.
        jump:     Only every ``jump``-th index can be a change-point
                  (``jump=1`` checks every index).

    Returns:
        Sorted breakpoint indices.  Each one is the end (exclusive) of a
        segment, so the last element is always ``n``.

    Raises:
        ValueError: if the signal is empty, has more than two dimensions or
            contains NaN or infinity, if ``jump`` is below 1, or if the
            signal is shorter than ``min_size``.
    """
    arr = np.asarray(signal, dtype=float)
    if arr.ndim == 1:
        arr = arr.reshape(-1, 1)
    if arr.ndim != 2 or arr.shape[0] == 0:
        raise ValueError("signal must be a non-empty 1-D or 2-D array")
    if not np.all(np.isfinite(arr)):
        raise ValueError("signal must not contain NaN or infinity")
    if jump < 1:
        raise ValueError("jump must be at least 1")

    n_samples = arr.shape[0]
    min_size = max(min_size, _COST_MIN_SIZE)
    if min_size > n_samples:
        raise ValueError(
            f"signal has {n_samples} sample(s); min_size={min_size} needs more"
        )

    gram = _rbf_gram(arr)

    # best[t] = (segments, costs) of the optimal segmentation of [0, t).
    # ``costs`` starts with the integer 0 of the empty segmentation, so the
    # Python ``sum`` below adds the same values in the same order as the
    # reference implementation.
    best: Dict[int, Tuple[Tuple[Tuple[int, int], ...], tuple]] = {0: ((), (0,))}
    admissible: List[int] = []

    ends = [k for k in range(0, n_samples, jump) if k >= min_size]
    ends.append(n_samples)

    for end in ends:
        admissible.append(((end - min_size) // jump) * jump)

        candidates = []
        for start in admissible:
            if start not in best:
                continue
            segments, costs = best[start]
            seg_cost = _segment_cost(gram, start, end) + pen
            candidates.append((segments + ((start, end),), costs + (seg_cost,)))

        totals = [sum(costs) for _, costs in candidates]
        winner = min(range(len(candidates)), key=totals.__getitem__)
        best[end] = candidates[winner]

        # Prune: keep a start only while it can still win by at most ``pen``.
        # zip() pairs starts and totals by position, as the reference does.
        bound = totals[winner] + pen
        admissible = [
            start for start, total in zip(admissible, totals) if total <= bound
        ]

    segments, _ = best[n_samples]
    return sorted(seg_end for _, seg_end in segments)

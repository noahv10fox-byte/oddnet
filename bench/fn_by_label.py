#!/usr/bin/env python3
"""Print the per-label false-negative table for a labeled corpus.

    PYTHONPATH=src python bench/fn_by_label.py [corpus]

The default corpus is /tmp/oddnet-corpus. Every label is normalized by
``oddnet.eval`` before it is counted, so the typo
``flow=From-Botnet-V1-UDP-Establishedd`` and the correct form add up as one
label. The table is built from the same present-flow map as ``tp`` and
``fn``, so its totals always match the evaluation totals.
"""

from __future__ import annotations

import sys
from pathlib import Path

from oddnet.eval import evaluate_corpus, format_eval


def main() -> int:
    corpus = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/oddnet-corpus")
    if not corpus.exists():
        print("oddnet: corpus not found: %s" % corpus, file=sys.stderr)
        return 2
    print(format_eval(evaluate_corpus(corpus, "balanced")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

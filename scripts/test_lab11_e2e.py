#!/usr/bin/env python3
"""LAB.11 G0 readiness end-to-end verification harness (`fos-t6oo6`).

Replays the hand-worked 12-unit carve (5), refused over-carve (8), 2-unit spend,
attenuated duplicate handle, cancellation, close, and stale handle probe at BOTH
4 KiB and 16 KiB page sizes against the real `fos-reference::Model` and
`fos-lab::oracle::check` without consulting Nucleus.

Requires 10 free, 2 spent, 0 live child resources, separate tombstone verification,
deterministic byte-for-byte replay across fresh processes, canary redaction, and
structured JSONL event logs.
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from oracle_readiness import main

CASES = (
    ("fos-t6oo6-12-unit-trace-4k", "lab11-trace", 4096),
    ("fos-t6oo6-12-unit-replay-4k", "lab11-trace", 4096),
    ("fos-t6oo6-12-unit-trace-16k", "lab11-trace", 16384),
    ("fos-t6oo6-12-unit-replay-16k", "lab11-trace", 16384),
    ("fos-t6oo6-invalid-page-size-refused", "lab11-trace", 8192),
    ("fos-t6oo6-seeded-double-refund-caught", "fos-1iq", 16384),
)

if __name__ == "__main__":
    sys.exit(main("lab11", CASES, 6))

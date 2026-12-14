#!/usr/bin/env python3
"""LAB.04 G0 readiness end-to-end verification harness (`fos-wse` / `fos-3iml4`).

Joins every required LAB.04 G0 unit row against the real `fos-reference::Model`
and `fos-lab::oracle::check` across BOTH 4 KiB and 16 KiB page sizes:
  - `fos-vfw`: live resource census & foreign reference survival + omitted retained
    mapping identifying missing owner (region 2)
  - `fos-1iq`: 12-unit carve (5), refused over-carve (8), spend (2), cancel ->
    10 free & 2 spent + immediate detection of a seeded second refund
  - `fos-lt0`: attenuated transferred handle after slot reuse catching BOTH revived
    rights (`Rights`) and acceptance of obsolete generation (`Authority`)
  - `fos-ofj`: quiescence & obligation linearity catching retained obligation past
    `Closed`, duplicate settlement (`Settlement`), and active guest (`Quiescence`).
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from oracle_readiness import PAGES, main

CASES = (
    ("fos-vfw-foreign-reference-survival", "fos-vfw-pos", 4096),
    *((f"fos-vfw-omitted-retained-mapping-{p}", "fos-vfw", p) for p in PAGES),
    *((f"fos-1iq-hand-worked-12-unit-{p}", "lab11-trace", p) for p in PAGES),
    *((f"fos-1iq-double-refund-{p}", "fos-1iq", p) for p in PAGES),
    *((f"fos-lt0-revived-rights-and-obsolete-gen-{p}", "fos-lt0", p) for p in PAGES),
    *((f"fos-ofj-quiescence-and-obligation-linearity-{p}", "fos-ofj", p) for p in PAGES),
    ("clean-fixture-repeat-12-unit-4k", "lab11-trace", 4096),
)

if __name__ == "__main__":
    sys.exit(main("lab04", CASES, 12))

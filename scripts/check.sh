#!/usr/bin/env bash
# Run the verifier from the selected revision, never from a peer's dirty tree.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo" || exit 2
# The job that judges every commit (scripts/gate_runs.py) names the one it wants.
rev=HEAD
if [[ ${1:-} == --commit ]]; then
    rev=${2:?--commit needs a revision}
    shift 2
    if [[ ${1:-} == --staged ]]; then
        echo "--staged is a preview on top of HEAD, so it takes no --commit" >&2
        exit 2
    fi
fi
base=$(git rev-parse --verify "$rev^{commit}")
tree=$(git rev-parse "$base^{tree}")
mode=committed
if [[ ${1:-} == --staged ]]; then
    tree=$(git write-tree)
    mode=staged
    shift
fi
scratch=${BIG_SCRATCH:-${TMPDIR:-/tmp}}
export_dir=$(mktemp -d "$scratch/frankenos-$tree.XXXXXXXX")
# BSD tar stops at the end marker. Drain the remaining block padding so
# pipefail still reports real archive errors without a spurious SIGPIPE.
git archive --format=tar "$tree" | { tar -xf - -C "$export_dir" && cat >/dev/null; }
if [[ ! -f "$export_dir/scripts/landing_gate.py" ]]; then
    echo "did not run: $tree lacks the landing runner" >&2
    exit 2
fi
if [[ ${1:-} == --hosted ]]; then
    shift
    exec python3 -IB "$export_dir/scripts/test_hst01_e2e.py" "$base" "$tree" "$mode" "$@"
fi
if [[ ${1:-} == --lab05 ]]; then
    shift
    exec python3 -IB "$export_dir/scripts/lab05_qemu_replay.py" --build-export "$base" "$tree" "$mode" "$@"
fi
exec python3 -IB "$export_dir/scripts/landing_gate.py" "$base" "$tree" "$mode" "$@"

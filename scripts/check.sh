#!/usr/bin/env bash
# Run the verifier from the selected revision, never from a peer's dirty tree.
set -euo pipefail
repo=$(git rev-parse --show-toplevel) || { echo "did not run: not inside a git worktree" >&2; exit 2; }
cd "$repo" || exit 2
# The job that judges every commit (scripts/gate_runs.py) names the one it wants.
rev=HEAD
if [[ ${1:-} == --commit ]]; then
    if [[ $# -lt 2 || -z ${2:-} ]]; then
        echo "did not run: --commit needs a revision" >&2
        exit 2
    fi
    rev=$2
    shift 2
    if [[ ${1:-} == --staged ]]; then
        echo "--staged is a preview on top of HEAD, so it takes no --commit" >&2
        exit 2
    fi
fi
base=$(git rev-parse --verify "$rev^{commit}") || { echo "did not run: invalid commit $rev" >&2; exit 2; }
tree=$(git rev-parse "$base^{tree}") || { echo "did not run: cannot resolve tree for $base" >&2; exit 2; }
mode=committed
if [[ ${1:-} == --staged ]]; then
    tree=$(git write-tree) || { echo "did not run: git write-tree failed" >&2; exit 2; }
    mode=staged
    shift
fi
scratch=${BIG_SCRATCH:-${TMPDIR:-/tmp}}
export_dir=$(mktemp -d "$scratch/frankenos-$tree.XXXXXXXX") || { echo "did not run: cannot create export dir" >&2; exit 2; }
# BSD tar stops at the end marker. Drain the remaining block padding so
# pipefail still reports real archive errors without a spurious SIGPIPE.
if ! git archive --format=tar "$tree" | { tar -xf - -C "$export_dir" && cat >/dev/null; }; then
    echo "did not run: git archive export failed for $tree" >&2
    exit 2
fi
if [[ -L "$export_dir/scripts" || ! -d "$export_dir/scripts" ]]; then
    echo "did not run: $tree lacks a real scripts directory" >&2
    exit 2
fi
if [[ -L "$export_dir/scripts/landing_gate.py" || ! -f "$export_dir/scripts/landing_gate.py" ]]; then
    echo "did not run: $tree lacks the landing runner" >&2
    exit 2
fi
if [[ ${1:-} == --hosted ]]; then
    shift
    entry="$export_dir/scripts/test_hst01_e2e.py"
    if [[ -L "$entry" || ! -f "$entry" ]]; then
        echo "did not run: $tree lacks scripts/test_hst01_e2e.py" >&2
        exit 2
    fi
    exec python3 -IB "$entry" "$base" "$tree" "$mode" "$@"
fi
if [[ ${1:-} == --lab05 ]]; then
    shift
    entry="$export_dir/scripts/lab05_qemu_replay.py"
    if [[ -L "$entry" || ! -f "$entry" ]]; then
        echo "did not run: $tree lacks scripts/lab05_qemu_replay.py" >&2
        exit 2
    fi
    exec python3 -IB "$entry" --build-export "$base" "$tree" "$mode" "$@"
fi
exec python3 -IB "$export_dir/scripts/landing_gate.py" "$base" "$tree" "$mode" "$@"

#!/usr/bin/env bash
# Builds the site's two WebAssembly programs (WASI preview1 commands) from the repository's own
# crates. src/build.ts picks them up here and content-hashes them.
#   fos-web.wasm    parts of the kernel, asked one question at a time (src/main.rs)
#   fos-guest.wasm  the whole kernel, on a virtual machine (src/bin/guest)
#   built.json      what they were made of, and their digests. The gate tells from it whether they
#                   are older than the sources.
# build.sh [commit]             With a commit rch builds exactly that one, whatever else the checkout
#                               holds. TARGET_DIR=<dir> is cargo's target directory, if not
#                               engine/target.
# build.sh --sources [commit]   Only says what the programs of the commit, or of the files as they
#                               are, would be made of.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
target="${TARGET_DIR:-$here/target}"

# One name for all files that go into the programs: the toolchain, this folder, each crate in
# Cargo.lock, each crate that src/ includes a file of with #[path], and the workspace's Cargo.toml,
# which some of them inherit from. The programs themselves cannot say it, because Cargo orders their
# code by the folder it builds in, and every worker has another one.
sources() (
  set -e
  cd "$repo"
  if [ -n "$1" ]; then
    lock="$(git show "$1:web/engine/Cargo.lock")"
    included="$(git grep -hF '#[path = "' "$1" -- web/engine/src || [ $? = 1 ])"
    files="$(git ls-tree -r "$1" -- rust-toolchain.toml Cargo.toml crates web/engine | awk '{print $3, $4}')"
  else
    lock="$(cat web/engine/Cargo.lock)"
    included="$(grep -rhF '#[path = "' web/engine/src || [ $? = 1 ])"
    paths="$(find rust-toolchain.toml Cargo.toml crates web/engine -name target -prune -o -type f -print)"
    files="$(printf '%s\n' "$paths" | git hash-object --no-filters --stdin-paths |
      paste -d' ' - <(printf '%s\n' "$paths"))"
  fi
  crates="$(printf '%s\n' "$lock" "$included" | awk -F'"' '
    /^name = / { printf "%s ", $2 }
    /#\[path = / && split($2, part, "crates/[^/]*/") == 2 { sub("/.*", "", part[2]); printf "%s ", part[2] }
  ')"
  printf '%s\n' "$files" | awk -v crates=" $crates" '
    { split($2, part, "/") }
    $2 == "rust-toolchain.toml" || $2 == "Cargo.toml" || $2 ~ /^web\/engine\/(Cargo\.|src\/)/ ||
      (part[1] == "crates" && index(crates, " " part[3] " ") && (part[4] == "src" || part[4] == "Cargo.toml"))
  ' | LC_ALL=C sort | git hash-object --stdin
)
if [ "${1:-}" = --sources ]; then
  sources "${2:-}"
  exit
fi

commit=""
if [ $# -gt 0 ]; then
  commit="$(git -C "$repo" rev-parse --verify "$1^{commit}")"
fi
made_of="$(sources "$commit")"
# Panic messages carry source paths, and trimmed ones name no folder of the builder.
build=(cargo build --manifest-path web/engine/Cargo.toml --locked --release --bins
  --target wasm32-wasip1 -Ztrim-paths --config 'profile.release.trim-paths="all"')
if command -v rch >/dev/null 2>&1; then
  from=(--require-remote)
  if [ -n "$commit" ]; then
    from+=(--base "$commit" --clean-overlay --no-overlay)
  fi
  (cd "$repo" && CARGO_TARGET_DIR="$target" rch exec "${from[@]}" -- "${build[@]}")
elif [ -n "$commit" ]; then
  echo "building a commit needs rch" >&2
  exit 1
else
  toolchain="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$repo/rust-toolchain.toml")"
  rustup target list --installed --toolchain "$toolchain" | grep -qx wasm32-wasip1 ||
    rustup target add wasm32-wasip1 --toolchain "$toolchain"
  (cd "$repo" && CARGO_TARGET_DIR="$target" "${build[@]}")
fi
# finish <name> <optimisation>. The first answers small questions, so its size is what counts. The
# second runs millions of instructions.
finish() {
  local built="$target/wasm32-wasip1/release/$1.wasm" to="$here/$1.wasm"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt "$2" --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
      --enable-mutable-globals "$built" -o "$to"
  else
    cp "$built" "$to"
  fi
  if LC_ALL=C grep -qaE '/(Users|Volumes|home|root|private|data/(tmp|projects))/' "$to"; then
    echo "$1.wasm names a folder of the machine that built it" >&2
    return 1
  fi
  printf '%s.wasm %d bytes\n' "$1" "$(wc -c <"$to")"
}
finish fos-web -Oz
finish fos-guest -O3
digest() { shasum -a 256 "$here/$1.wasm" | cut -d' ' -f1; }
printf '{"sources": "%s", "fos-web": "%s", "fos-guest": "%s"}\n' \
  "$made_of" "$(digest fos-web)" "$(digest fos-guest)" >"$here/built.json"

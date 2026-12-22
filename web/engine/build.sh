#!/usr/bin/env bash
# Builds the site's two WebAssembly programs (WASI preview1 commands) from the repository's own
# crates. src/build.ts picks them up here and content-hashes them.
#   fos-web.wasm    parts of the kernel, asked one question at a time (src/main.rs)
#   fos-guest.wasm  the whole kernel, on a virtual machine (src/bin/guest)
#   TARGET_DIR=<dir>  cargo's target directory, if not engine/target
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
toolchain="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$here/../../rust-toolchain.toml")"
target="${TARGET_DIR:-$here/target}"
rustup target list --installed --toolchain "$toolchain" | grep -qx wasm32-wasip1 ||
  rustup target add wasm32-wasip1 --toolchain "$toolchain"
# Panic messages carry source paths. These keep the builder's home directory out of a public file.
sysroot="$(RUSTUP_TOOLCHAIN="$toolchain" rustc --print sysroot)"
export RUSTFLAGS="--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rust --remap-path-prefix=$(cd "$here/../.." && pwd)=/frankenos"
build=(cargo build --manifest-path "$here/Cargo.toml" --target-dir "$target" --release --bins
  --target wasm32-wasip1)
if command -v rch >/dev/null 2>&1; then
  # The wasm target is installed here, not on the rch workers. rch builds a project outside its
  # canonical root on the local lane, so the build runs from a neutral directory.
  (cd "${TMPDIR:-/tmp}" && RUSTUP_TOOLCHAIN="$toolchain" rch exec -- "${build[@]}")
else
  RUSTUP_TOOLCHAIN="$toolchain" "${build[@]}"
fi
# finish <built name> <name here> <optimisation>. The first answers small questions, so its size is
# what counts. The second runs millions of instructions.
finish() {
  local built="$target/wasm32-wasip1/release/$1.wasm" to="$here/$2.wasm"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt "$3" --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
      --enable-mutable-globals "$built" -o "$to"
  else
    cp "$built" "$to"
  fi
  if grep -qaF "$HOME" "$to"; then
    echo "$2.wasm names $HOME" >&2
    return 1
  fi
  printf '%s.wasm %d bytes\n' "$2" "$(wc -c <"$to")"
}
finish fos-web fos-web -Oz
finish guest fos-guest -O3

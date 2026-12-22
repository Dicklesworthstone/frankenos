#!/usr/bin/env bash
# Builds the site's engine (a WASI preview1 command) from the repository's own crates
# into engine/fos-web.wasm, where src/build.ts picks it up and content-hashes it.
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
build=(cargo build --manifest-path "$here/Cargo.toml" --target-dir "$target" --release
  --target wasm32-wasip1)
if command -v rch >/dev/null 2>&1; then
  # The wasm target is installed here, not on the rch workers. rch builds a project outside its
  # canonical root on the local lane, so the build runs from a neutral directory.
  (cd "${TMPDIR:-/tmp}" && RUSTUP_TOOLCHAIN="$toolchain" rch exec -- "${build[@]}")
else
  RUSTUP_TOOLCHAIN="$toolchain" "${build[@]}"
fi
built="$target/wasm32-wasip1/release/fos-web.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
    --enable-mutable-globals "$built" -o "$here/fos-web.wasm"
else
  cp "$built" "$here/fos-web.wasm"
fi
if grep -qaF "$HOME" "$here/fos-web.wasm"; then
  echo "fos-web.wasm names $HOME" >&2
  exit 1
fi
printf 'fos-web.wasm %d bytes\n' "$(wc -c <"$here/fos-web.wasm")"

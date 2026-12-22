#!/usr/bin/env bash
# Builds the Linux programs that the page boots, each as one static Arm64 executable on a disk of its
# own in engine/disks/. They change only when their sources do, so the results are kept in git.
#
#   console  crates/tools/fos-sh's guest console, the program the QEMU lanes boot
#   sqlite   SQLite, as published on sqlite.org
#   lua      Lua, as published on lua.org
#   lab      the same Lua with engine/lab/sys.c, which gives scripts raw Linux system calls
#
#   WORK=<dir>  where sources are unpacked and built (needed: it takes about 300 MB)
#   programs.sh [name...]
# Needs zig (its C compiler and musl), rustup, python3 and curl.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
: "${WORK:?set WORK to a scratch directory}"
mkdir -p "$WORK/sources" "$here/disks"
agent="frankenos-agent (+https://github.com/Dicklesworthstone/frankenos)"
export ZIG_GLOBAL_CACHE_DIR="$WORK/zig" ZIG_LOCAL_CACHE_DIR="$WORK/zig"

LUA=lua-5.4.7
LUA_SHA256=9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30
SQLITE=sqlite-amalgamation-3550000
SQLITE_SHA256=c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782

# fetch <url> <sha256> <file>: an archive is unpacked only if it is the expected one.
fetch() {
  local file="$WORK/sources/$3"
  [ -f "$file" ] || curl -fsSL -A "$agent" -o "$file" "$1"
  echo "$2  $file" | shasum -a 256 -c - >/dev/null
}
cc=(zig cc -target aarch64-linux-musl -static -s -ffunction-sections -fdata-sections
  -Wl,--gc-sections -Wl,--image-base=0x400000)

build_lua() { # build_lua <output> <main source>
  fetch "https://www.lua.org/ftp/$LUA.tar.gz" "$LUA_SHA256" "$LUA.tar.gz"
  tar -xzf "$WORK/sources/$LUA.tar.gz" -C "$WORK/sources"
  cd "$WORK/sources/$LUA/src"
  local library=(l[!u]*.c lundump.c lutf8lib.c)
  "${cc[@]}" -O2 -I. -o "$1" "${library[@]}" "$2" -lm
}
build() {
  local out="$WORK/$1"
  case "$1" in
  lua) (build_lua "$out" lua.c) ;;
  lab) (build_lua "$out" "$here/lab/sys.c") ;;
  sqlite)
    fetch "https://sqlite.org/2026/$SQLITE.zip" "$SQLITE_SHA256" "$SQLITE.zip"
    unzip -qo "$WORK/sources/$SQLITE.zip" -d "$WORK/sources"
    (cd "$WORK/sources/$SQLITE" && "${cc[@]}" -Os -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION \
      -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_ENABLE_MATH_FUNCTIONS -o "$out" sqlite3.c shell.c -lm)
    ;;
  console)
    local flags="-Crelocation-model=static -Clink-arg=--image-base=0x400000 -Cstrip=symbols"
    # rch builds here, from a neutral directory, for the reason build.sh gives.
    local run=(env)
    if command -v rch >/dev/null 2>&1; then run=(rch exec --); fi
    (cd "${TMPDIR:-/tmp}" &&
      RUSTUP_TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$repo/rust-toolchain.toml")" \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
        RUSTFLAGS="$flags --remap-path-prefix=$repo=/frankenos" \
        "${run[@]}" cargo build --manifest-path "$repo/crates/tools/fos-sh/Cargo.toml" --target-dir "$WORK/console-target" \
        --release --target aarch64-unknown-linux-musl --example guest)
    cp "$WORK/console-target/aarch64-unknown-linux-musl/release/examples/guest" "$out"
    ;;
  *) echo "no program named $1" >&2 && return 1 ;;
  esac
  # The console starts its services from /data/bin/desk.
  local path="bin/$1"
  if [ "$1" = console ]; then path=bin/desk; fi
  python3 "$here/disk.py" "$out" "$path" "$here/disks/$1"
}
for name in "${@:-console sqlite lua lab}"; do
  for one in $name; do build "$one"; done
done

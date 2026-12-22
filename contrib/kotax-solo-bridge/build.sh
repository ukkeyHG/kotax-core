#!/usr/bin/env bash
set -euo pipefail

SRC=/home/kotax/kotax-core/src
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BRIDGE_CPP="$SCRIPT_DIR/kotax-solo-bridge.cpp"
BUILD_ROOT=/tmp/kotax_bridge_build
rm -rf "$BUILD_ROOT"
mkdir -p "$BUILD_ROOT/win" "$BUILD_ROOT/lin"

C_FILES=(
  crypto/x11/blake.c
  crypto/x11/bmw.c
  crypto/x11/cubehash.c
  crypto/x11/groestl.c
  crypto/x11/jh.c
  crypto/x11/keccak.c
  crypto/x11/luffa.c
  crypto/x11/simd.c
  crypto/x11/skein.c
  crypto/ghostrider/sph_fugue.c
  crypto/ghostrider/sph_hamsi.c
  crypto/ghostrider/sph_shabal.c
  crypto/ghostrider/sph_whirlpool.c
  cryptonote/aesb.c
  cryptonote/c_blake256.c
  cryptonote/c_groestl.c
  cryptonote/c_jh.c
  cryptonote/c_keccak.c
  cryptonote/c_skein.c
  cryptonote/hash-ops.c
  cryptonote/oaes_lib.c
  cryptonote/slow-hash.c
)

CPP_FILES=(
  hash_ghostrider.cpp
  crypto/x11/aes.cpp
  crypto/x11/dispatch.cpp
  crypto/x11/echo.cpp
  crypto/x11/shavite.cpp
  crypto/sha256.cpp
  crypto/sha256_sse4.cpp
  arith_uint256.cpp
  uint256.cpp
  util/strencodings.cpp
  univalue/lib/univalue.cpp
  univalue/lib/univalue_get.cpp
  univalue/lib/univalue_read.cpp
  univalue/lib/univalue_write.cpp
)

build_target() {
  local target="$1"
  local cc="$2"
  local cxx="$3"
  local extra_inc="$4"
  local link_flags="$5"
  local out_bin="$6"
  local objdir="$BUILD_ROOT/$target"

  echo "=== Building $target -> $out_bin ==="
  local inc="-I$SRC -I$SRC/crypto/ghostrider -I$SRC/univalue/include $extra_inc"
  local cflags="-O2 -fno-strict-aliasing $inc"
  local cxxflags="-O2 -std=c++20 -fno-strict-aliasing $inc"
  local objs=()

  for f in "${C_FILES[@]}"; do
    local obj="$objdir/$(echo "$f" | tr '/' '_').o"
    $cc $cflags -c "$SRC/$f" -o "$obj"
    objs+=("$obj")
  done
  for f in "${CPP_FILES[@]}"; do
    local obj="$objdir/$(echo "$f" | tr '/' '_').o"
    $cxx $cxxflags -c "$SRC/$f" -o "$obj"
    objs+=("$obj")
  done
  local bobj="$objdir/kotax_solo_bridge.o"
  $cxx $cxxflags -c "$BRIDGE_CPP" -o "$bobj"
  objs+=("$bobj")

  $cxx -o "$out_bin" "${objs[@]}" $link_flags
  ls -lh "$out_bin"
}

build_target win \
  x86_64-w64-mingw32-gcc \
  x86_64-w64-mingw32-g++ \
  "-I/home/kotax/kotax-core/depends/x86_64-w64-mingw32/include" \
  "-static -static-libgcc -static-libstdc++ -lws2_32" \
  "/tmp/kotax_bridge_build/kotax-solo-bridge.exe"

echo "=== WIN DLL DEPS ==="
x86_64-w64-mingw32-objdump -p /tmp/kotax_bridge_build/kotax-solo-bridge.exe | grep "DLL Name"

build_target lin \
  gcc \
  g++ \
  "" \
  "-pthread" \
  "/home/kotax/kotax-linux64/kotax-solo-bridge"

cp /tmp/kotax_bridge_build/kotax-solo-bridge.exe /mnt/c/coin/kotax-miner/kotax-solo-bridge.exe
chmod +x /home/kotax/kotax-linux64/kotax-solo-bridge
rm -rf "$BUILD_ROOT"
echo "=== ALL_BUILDS_OK ==="

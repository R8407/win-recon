#!/usr/bin/env bash
# Build this project on Kali where mingw-w64 is one apt-install away.
#
# Prereqs on Kali:
#   sudo apt install -y mingw-w64 mingw-w64-tools mingw-w64-common
#
# This stub picks up every .cpp / .cc / .c in the repo root and links against ws2_32/advapi32/bcrypt.
# For projects whose vcxproj has subfolders or custom includes, edit SRC/CXXFLAGS before running.
set -eu
cd "$(dirname "$(readlink -f "$0")")"
CXX="${CXX:-x86_64-w64-mingw32-g++}"
CXXFLAGS="${CXXFLAGS:--O2 -s -static -municode -std=gnu++17}"
LDFLAGS="${LDFLAGS:--lws2_32 -ladvapi32 -lbcrypt}"
SRC=( *.cpp *.cc *.c )
OUT="${OUT:-$(basename "$PWD").exe}"
# filter non-existent globs
for i in "${!SRC[@]}"; do [ -e "${SRC[$i]}" ] || unset 'SRC[$i]'; done
if [ ${#SRC[@]} -eq 0 ]; then
  echo "no top-level C/C++ sources — edit this script to point at the real source tree" >&2
  exit 1
fi
echo "+ $CXX $CXXFLAGS ${SRC[*]} -o $OUT $LDFLAGS"
$CXX $CXXFLAGS "${SRC[@]}" -o "$OUT" $LDFLAGS
echo "built: $OUT"

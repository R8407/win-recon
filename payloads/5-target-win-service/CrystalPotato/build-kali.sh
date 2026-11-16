#!/usr/bin/env bash
# Crystal-lang project. Direct Windows cross-compile is painful.
# Easiest path:
#   1. Grab the author's prebuilt release:
#      https://github.com/ricardojoserf/CrystalPotato/releases
#   2. Or build in Docker:
#      docker run --rm -v $PWD:/src -w /src 84codes/crystal:latest-alpine crystal build CrystalPotato.cr --release --cross-compile --target "x86_64-pc-windows-gnu"
#      Then on a Windows machine: link the resulting .o into a .exe
#      (see Crystal docs on windows cross-compile)
set -eu
echo "see this file's comments; author's release binary is the fastest path"
exit 1

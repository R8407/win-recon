#!/usr/bin/env bash
# prep-all.sh — iterates every cloned repo and does the right prep:
#   Python repos  → python3 -m venv .venv && .venv/bin/pip install -r requirements.txt / -e .
#   Rust repos    → rustup target add x86_64-pc-windows-gnu && cargo build --release --target ...
#   C++ MSVC repos→ print "run build.sh on Kali" + ensures a build.sh exists
#   C target bins → make
# Idempotent. Logs to notes/prep.log

set -u
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
P="$ROOT/payloads"
LOG="$ROOT/notes/prep.log"
: > "$LOG"

say(){ printf '%s\n' "$*" | tee -a "$LOG"; }
sect(){ printf '\n== %s ==\n' "$*" | tee -a "$LOG"; }

# ---------- Python repos ---------
# Repo set keyed by relative path; venv at $repo/.venv
prep_python() {
  local repo="$1"
  local reqs=()
  [[ -f "$repo/requirements.txt" ]] && reqs+=( -r "$repo/requirements.txt" )
  [[ -f "$repo/pyproject.toml"   ]] && reqs+=( -e "$repo" )
  if [[ -z "${reqs[*]}" ]]; then
    say "  [-] $repo — no pyproject/requirements, skipping venv"
    return 0
  fi
  if [[ -d "$repo/.venv" ]]; then
    say "  [=] $repo — venv exists"
  else
    say "  [>] $repo — python3 -m venv .venv"
    python3 -m venv "$repo/.venv" || { say "  [-] venv failed"; return 1; }
  fi
  say "  [>] $repo — pip install ${reqs[*]}"
  "$repo/.venv/bin/pip" install -q --disable-pip-version-check "${reqs[@]}" >> "$LOG" 2>&1 && \
    say "  [+] $repo — venv ready: source .venv/bin/activate" || \
    say "  [-] $repo — pip install failed; see prep.log"
}

# ---------- Rust repos → Windows binary ---------
prep_rust_win() {
  local repo="$1"
  (
    cd "$repo"
    if ! rustup show active-toolchain 2>/dev/null | grep -q .; then
      say "  [!] $repo — no rustup; using system cargo (may lack x86_64-pc-windows-gnu std)"
    fi
    if ! rustc --print target-list | grep -q '^x86_64-pc-windows-gnu$'; then
      say "  [-] $repo — rustc doesn't know x86_64-pc-windows-gnu target"
      return 1
    fi
    # try to add the target silently (requires rustup)
    rustup target add x86_64-pc-windows-gnu >/dev/null 2>&1 || true
    if [[ ! -d "$(rustc --print sysroot)/lib/rustlib/x86_64-pc-windows-gnu" ]]; then
      say "  [-] $repo — Rust Windows std not installed. Install on Kali: rustup target add x86_64-pc-windows-gnu && apt install mingw-w64"
      return 1
    fi
    if ! command -v x86_64-w64-mingw32-gcc >/dev/null; then
      say "  [-] $repo — mingw-w64 linker missing (apt install mingw-w64 on Kali, pacman -S mingw-w64-gcc on Arch)"
      return 1
    fi
    say "  [>] $repo — cargo build --release --target x86_64-pc-windows-gnu"
    cargo build --release --target x86_64-pc-windows-gnu >> "$LOG" 2>&1 && \
      say "  [+] $repo — target/x86_64-pc-windows-gnu/release/*.exe" || \
      say "  [-] $repo — cargo build failed; see prep.log"
  )
}

# ---------- C sources with Makefile → Linux target ---------
prep_c_make() {
  local repo="$1"
  (
    cd "$repo"
    if ! command -v make >/dev/null; then say "  [-] $repo — no make"; return 1; fi
    say "  [>] $repo — make"
    if make >> "$LOG" 2>&1; then
      say "  [+] $repo — built"
    else
      say "  [-] $repo — make failed; see prep.log"
    fi
  )
}

# ---------- C++ MSVC / vcxproj → emit TODO ----------
prep_vcxproj_stub() {
  local repo="$1"
  if [[ -f "$repo/build-kali.sh" ]]; then
    say "  [=] $repo — build-kali.sh present"
    return 0
  fi
  cat > "$repo/build-kali.sh" <<'EOS'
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
EOS
  chmod +x "$repo/build-kali.sh"
  say "  [+] $repo — wrote build-kali.sh stub (run on Kali)"
}

# ---------- Dispatch ----------
sect "Bucket A — Python attacker-side"
for r in \
  "$P/1-attacker-unauth/wp2shell-poc" \
  "$P/1-attacker-unauth/CVE-2026-63077" \
  "$P/1-attacker-unauth/watchTowr-vs-Citrix-Netscaler-PreAuth-RCE-CVE-2026-8452" \
  "$P/1-attacker-unauth/php2shell" \
  "$P/2-attacker-authed/CVE-2026-54121" \
  "$P/2-attacker-authed/vbkVomit" \
  "$P/3-attacker-post-admin/Synology-Inventory-Decryptor" \
  "$P/9-special-infra/NachoMDM" \
  ; do
  [[ -d "$r" ]] && prep_python "$r"
done

sect "Bucket A — PowerShell / Ruby / standalone (nothing to install)"
for r in \
  "$P/2-attacker-authed/ResetNightmare" \
  "$P/1-attacker-unauth/msf-modules" \
  ; do
  say "  [=] $r — standalone, no venv needed"
done

sect "Bucket A — C# (SCCM) — needs mono+msbuild OR dotnet on Kali"
r="$P/1-attacker-unauth/SCCM-CVE-2026-47301-Remote-Code-Execution-Exploit"
[[ -d "$r" ]] && cat > "$r/build-kali.sh" <<'EOS'
#!/usr/bin/env bash
# C# .NET project. On Kali:
#   sudo apt install -y mono-devel nuget   # or:   dotnet-sdk-6.0
#   nuget restore C1_AFW.sln
#   msbuild /p:Configuration=Release C1_AFW.sln
# OR with dotnet:
#   dotnet build -c Release C1_AFW.csproj
set -eu
cd "$(dirname "$(readlink -f "$0")")"
if command -v dotnet >/dev/null; then
  dotnet restore C1_AFW.csproj
  dotnet build -c Release C1_AFW.csproj -o out/
elif command -v msbuild >/dev/null; then
  nuget restore C1_AFW.sln || true
  msbuild /p:Configuration=Release C1_AFW.sln
else
  echo "install dotnet-sdk-6.0 or mono-devel+nuget on Kali"; exit 1
fi
EOS
chmod +x "$r/build-kali.sh" 2>/dev/null
say "  [+] $r — build-kali.sh written"

sect "Bucket B — Rust → Windows (try cross-compile here)"
prep_rust_win "$P/4-target-win-lowpriv/AxHunter"
prep_rust_win "$P/4-target-win-lowpriv/Foxit-CVE-2026-57239"

sect "Bucket B — C++ MSVC → Windows (stub build-kali.sh)"
for r in \
  "$P/4-target-win-lowpriv/LegacyHive" \
  "$P/4-target-win-lowpriv/p3-loader" \
  "$P/4-target-win-lowpriv/ShieldBreak" \
  "$P/4-target-win-lowpriv/ShieldCrash" \
  "$P/3-attacker-post-admin/DCOMUploadExec" \
  "$P/6-target-win-admin/LogonStealer" \
  "$P/6-target-win-admin/HiveOracle" \
  ; do
  [[ -d "$r" ]] && prep_vcxproj_stub "$r"
done

sect "Bucket B — Crystal → Windows (special case)"
r="$P/5-target-win-service/CrystalPotato"
if [[ -d "$r" ]]; then
  cat > "$r/build-kali.sh" <<'EOS'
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
EOS
  chmod +x "$r/build-kali.sh"
  say "  [+] $r — build-kali.sh stub (recommend author's release binary)"
fi

sect "Bucket C — Linux kernel LPE → make"
prep_c_make "$P/7-target-linux-lowpriv/GhostLock-CVE-2026-43499"
prep_c_make "$P/7-target-linux-lowpriv/vsockdrop"

sect "Bucket C — cups2root (single .py, no build)"
say "  [=] cups2root — single python script, ready to run"

sect "done"
say "see $LOG"

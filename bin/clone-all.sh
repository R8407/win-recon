#!/usr/bin/env bash
# Clone every known-URL exploit repo into payloads/<priv-bucket>/.
# Idempotent: already-cloned repos are skipped. Fully logged per repo.
set -u
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
P="$ROOT/payloads"
LOG="$ROOT/notes/clone.log"
: > "$LOG"

# dst_dir  repo_url
clone() {
  local dst="$1" url="$2" name
  name="$(basename "$url")"
  local out="$P/$dst/$name"
  if [[ -d "$out/.git" ]]; then
    printf '[=] skip %-45s already present\n' "$dst/$name" | tee -a "$LOG"
    return 0
  fi
  printf '[>] clone %-45s %s\n' "$dst/$name" "$url" | tee -a "$LOG"
  if timeout 90 git clone --depth 1 -q "$url" "$out" 2>>"$LOG"; then
    printf '[+] ok   %-45s %s\n' "$dst/$name" "$(du -sh "$out" | cut -f1)" | tee -a "$LOG"
  else
    printf '[-] FAIL %-45s see clone.log\n' "$dst/$name" | tee -a "$LOG"
    rm -rf "$out"
  fi
}

# ---- Bucket A: attacker-side ----
# 🔵 preauth
clone 1-attacker-unauth https://github.com/Icex0/wp2shell-poc
clone 1-attacker-unauth https://github.com/sfewer-r7/CVE-2026-63077
clone 1-attacker-unauth https://github.com/OmriBaso/SCCM-CVE-2026-47301-Remote-Code-Execution-Exploit
clone 1-attacker-unauth https://github.com/watchtowrlabs/watchTowr-vs-Citrix-Netscaler-PreAuth-RCE-CVE-2026-8452
clone 1-attacker-unauth https://github.com/devploit/php2shell

# 🟡 authed-AD / cred
clone 2-attacker-authed https://github.com/aniqfakhrul/CVE-2026-54121
clone 2-attacker-authed https://github.com/Semperis-Community/ResetNightmare
clone 2-attacker-authed https://github.com/mattmillen15/vbkVomit

# 🔴 post-admin lateral
clone 3-attacker-post-admin https://github.com/deepinstinct/DCOMUploadExec

# 🔵/D rogue infra
clone 9-special-infra      https://github.com/AmberWolfCyber/NachoMDM

# ---- Bucket B: Windows target binaries ----
# 🟢 lowpriv → SYSTEM (or lowpriv execution)
clone 4-target-win-lowpriv https://github.com/Orange-Cyberdefense/p3-loader
clone 4-target-win-lowpriv https://github.com/MSNightmare/LegacyHive
clone 4-target-win-lowpriv https://github.com/BlackSnufkin/AxHunter
clone 4-target-win-lowpriv https://github.com/MSNightmare/ShieldBreak
clone 4-target-win-lowpriv https://github.com/MSNightmare/ShieldCrash

# 🔴 admin / post-admin on Windows
clone 6-target-win-admin   https://github.com/S12cybersecurity/LogonStealer
clone 6-target-win-admin   https://github.com/sailay1996/HiveOracle

# ---- Bucket C: Linux kernel LPE ----
# 🟢 lowpriv
clone 7-target-linux-lowpriv https://github.com/NebuSec/CyberMeowfia
clone 7-target-linux-lowpriv https://github.com/MaherAzzouzi/vsockdrop

# 🟡 group membership
clone 8-target-linux-group   https://github.com/v12-security/pocs

# ---- hunt-only (no repo yet in paste — leave README notes) ----
# Rails CVE-2026-66066 — repo URL not in paste
# Synology-Inventory-Decryptor — repo URL not in paste
# Foxit CVE-2026-57239 — repo URL not in paste
# CrystalPotato — blog URL only; hunt the repo
# Plug & Pwn — plugandpwn.com only; may not have single repo

printf '\n[done] see %s\n' "$LOG"

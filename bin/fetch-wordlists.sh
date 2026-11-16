#!/usr/bin/env bash
# fetch-wordlists.sh — mirror the Kali-standard wordlists into ./wordlists/
#   rockyou + xato usernames + common seclists subsets (dirb common, raft)
# Idempotent — skips files already on disk.
set -u
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
D="$ROOT/wordlists"
mkdir -p "$D"

# name  url
declare -A W
W[rockyou.txt.tar.gz]="https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt"
W[xato-10m.txt]="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Usernames/xato-net-10-million-usernames.txt"
W[xato-10m-dup-removed.txt]="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Usernames/xato-net-10-million-usernames-dup.txt"
W[names.txt]="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Usernames/Names/names.txt"
W[dirb-common.txt]="https://raw.githubusercontent.com/v0re/dirb/master/wordlists/common.txt"
W[raft-small-words.txt]="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-small-words.txt"
W[raft-medium-words.txt]="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-words.txt"
W[subdomains-top1million-5000.txt]="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt"
W[common-passwords-10k.txt]="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt"
W[season-year-passwords.txt]="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases/md5decryptor-uk.txt"

for name in "${!W[@]}"; do
  dst="$D/$name"
  if [[ -s "$dst" ]]; then
    printf '  [=] %s\n' "$name"
    continue
  fi
  printf '  [>] %s\n' "$name"
  if curl -sL --max-time 180 -o "$dst.tmp" "${W[$name]}" && [[ -s "$dst.tmp" ]]; then
    mv "$dst.tmp" "$dst"
    printf '  [+] %s  (%s)\n' "$name" "$(du -h "$dst" | cut -f1)"
  else
    rm -f "$dst.tmp"
    printf '  [-] %s  fetch failed\n' "$name"
  fi
done

printf '\nUse with:\n'
printf '  ./winrecon.sh -t T --wl %s/common-passwords-10k.txt --ul %s/xato-10m.txt kerberos\n' "$D" "$D"

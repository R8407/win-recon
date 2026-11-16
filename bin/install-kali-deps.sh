#!/usr/bin/env bash
# install-kali-deps.sh — one-shot bootstrap for a Kali box so winrecon.sh runs clean.
set -e
if ! command -v apt >/dev/null; then
  echo "This script assumes Kali / Debian apt. Adapt for Arch." >&2
  exit 1
fi
sudo apt update
sudo apt install -y \
  nmap rustscan masscan ncat dnsutils netcat-openbsd \
  smbclient smbmap rpcclient enum4linux-ng ldap-utils ldap-scripts windapsearch \
  seclists wordlists \
  impacket-scripts python3-impacket \
  evil-winrm \
  bloodhound-python bloodhound.py \
  responder mitm6 \
  feroxbuster gobuster ffuf nikto whatweb wafw00f \
  sslscan sslyze testssl.sh \
  hashcat john hydra \
  onesixtyone snmp snmp-mibs-downloader \
  freerdp2-x11 \
  nbtscan nbtscan-unixwiz \
  smtp-user-enum \
  jq curl wget git

# pipx extras
if ! command -v pipx >/dev/null; then sudo apt install -y pipx; fi
pipx ensurepath
pipx install netexec                 # nxc replaces crackmapexec; auto-updates
pipx install certipy-ad              # ADCS attack toolkit
pipx install bloodhound              # bloodhound.py v2 collector (sometimes different pkg name)
pipx install adidnsdump
pipx install enum4linux-ng || true

# kerbrute static binary (not in apt)
if ! command -v kerbrute >/dev/null; then
  curl -sL -o /tmp/kerbrute https://github.com/ropnop/kerbrute/releases/latest/download/kerbrute_linux_amd64
  sudo install -m 0755 /tmp/kerbrute /usr/local/bin/kerbrute
fi

echo "[+] dependencies installed. run ./winrecon.sh -h"

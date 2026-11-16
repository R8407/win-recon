#!/usr/bin/env bash
# win-recon — automated Windows / AD CTF recon → exploit → privesc toolkit.
# Design goal: run from Kali. Each stage tolerates missing tools.
# Repo layout:
#   winrecon.sh              — this file (orchestrator)
#   config/ports.conf        — forced-probe port list
#   modules/*.sh             — per-service workers
#   payloads/privesc/        — winPEAS, PowerUp, SharpUp, Seatbelt, etc.
#   loot/<target>/<stamp>/   — per-run outputs + REPORT.md
set -o pipefail

WR_HOME="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
export WR_HOME

usage() {
cat <<USAGE
${0##*/}  — Windows / AD CTF recon driver

usage:
  $0 -t <ip|host> [options]  <stage> [stage ...]

stages (run in order; or 'all'):
  scan        nmap tcp/udp + forced-probe of ports.conf (ignores nmap "closed")
  smb         SMB  (139/445)  anon → shares → users → RID → cve   [--user/--pass bump up]
  rpc         MSRPC (135/593/epmap) + endpoints
  netbios     137 UDP
  ldap        389/636/3268 — anon + authed, bloodhound
  kerberos    88 — kerbrute user enum, AS-REP, GetUserSPNs
  dns         53  — zone transfer, SRV, ANY, _msdcs lookups
  winrm       5985/5986 — probe + auth test
  rdp         3389 — NLA/SecLayer/CertDump
  mssql       1433 — xp_cmdshell, impacket, nmap scripts
  web         80/443/8080/8443/other — IIS fingerprint, ferox/gobuster, nikto
  smtp        25/465/587 VRFY/EXPN
  ftp         21 anon
  vulns       MS17-010, SMBGhost, Zerologon, PrintNightmare, PetitPotam, nopac, sAM
  ad          Full AD attack chain (pwspray, kerberoast, asrep, acl, dcsync, delegation, adcs)
  privesc-win    Drop winPEAS + PowerUp + SharpUp + Seatbelt + Potatoes + mimikatz via SMB/HTTP
  privesc-linux  Drop linPEAS + LES + pspy + traitor + CDK + static socat/ncat + kernel-exploit sources

  all         = scan smb rpc netbios ldap kerberos dns winrm rdp mssql web smtp ftp vulns
  authed      = ldap kerberos smb rpc ad winrm mssql vulns   (needs -u/-p or -H)
  fast        = scan smb rpc ldap kerberos dns winrm rdp

options:
  -t HOST       target IP or hostname                 (REQUIRED)
  -u USER       username (domain or local)
  -p PASS       password
  -H HASH       NTLM hash (LM:NT or :NT)
  -d DOMAIN     AD domain (e.g. htb.local)
  --dc IP       DC IP if different from -t
  --name HOST   explicit host/computer name
  --lhost IP    attacker IP for stagers (auto-detects tun0/wg0)
  --lport N     stager listener port                  (default 4444)
  --wl FILE     wordlist for sprays                   (default rockyou)
  --ul FILE     userlist for enum                     (default xato-10m)
  --no-color    disable color output
  --out DIR     override loot output root
  -h --help     this

tips:
  - Add -u/-p/-H and re-run specific stages to escalate from unauth to authed.
  - 'scan' always runs first if ports.conf-forced probes aren't on disk yet.
  - All raw tool output is at loot/<target>/<stamp>/<stage>.log, with a REPORT.md summary.
USAGE
}

# ---- defaults
WR_TARGET=; WR_USER=; WR_PASS=; WR_HASH=; WR_DOMAIN=; WR_DC_IP=; WR_HOSTNAME=
WR_LHOST=; WR_LPORT=4444; WR_WORDLIST=; WR_USERLIST=; WR_COLOR=1
OUT_ROOT="$WR_HOME/loot"
STAGES=()

# ---- parse
while [[ $# -gt 0 ]]; do
  case "$1" in
    -t)            WR_TARGET="$2"; shift 2;;
    -u)            WR_USER="$2"; shift 2;;
    -p)            WR_PASS="$2"; shift 2;;
    -H)            WR_HASH="$2"; shift 2;;
    -d)            WR_DOMAIN="$2"; shift 2;;
    --dc)          WR_DC_IP="$2"; shift 2;;
    --name)        WR_HOSTNAME="$2"; shift 2;;
    --lhost)       WR_LHOST="$2"; shift 2;;
    --lport)       WR_LPORT="$2"; shift 2;;
    --wl)          WR_WORDLIST="$2"; shift 2;;
    --ul)          WR_USERLIST="$2"; shift 2;;
    --no-color)    WR_COLOR=0; shift;;
    --out)         OUT_ROOT="$2"; shift 2;;
    -h|--help)     usage; exit 0;;
    all|fast|authed|scan|smb|rpc|netbios|ldap|kerberos|dns|winrm|rdp|mssql|web|smtp|ftp|vulns|ad|privesc-win|privesc-linux|privesc)
                   STAGES+=("$1"); shift;;
    --)            shift; break;;
    *)             echo "unknown arg: $1" >&2; usage; exit 2;;
  esac
done

[[ -z "$WR_TARGET"  ]] && { usage; exit 2; }
[[ ${#STAGES[@]} -eq 0 ]] && STAGES=(scan smb rpc netbios ldap kerberos dns winrm rdp mssql web smtp ftp vulns)

# expand groups
expand_stages() {
  local out=()
  for s in "${STAGES[@]}"; do
    case "$s" in
      all)    out+=(scan smb rpc netbios ldap kerberos dns winrm rdp mssql web smtp ftp vulns);;
      fast)   out+=(scan smb rpc ldap kerberos dns winrm rdp);;
      authed) out+=(scan ldap kerberos smb rpc ad winrm mssql vulns);;
      *)      out+=("$s");;
    esac
  done
  STAGES=("${out[@]}")
}
expand_stages

STAMP="$(date +%Y%m%d-%H%M%S)"
WR_LOOT="$OUT_ROOT/$WR_TARGET/$STAMP"
mkdir -p "$WR_LOOT"
ln -sfn "$STAMP" "$OUT_ROOT/$WR_TARGET/latest" 2>/dev/null || true

export WR_TARGET WR_USER WR_PASS WR_HASH WR_DOMAIN WR_DC_IP WR_HOSTNAME
export WR_LHOST WR_LPORT WR_WORDLIST WR_USERLIST WR_COLOR
export WR_LOOT

# ---- load helpers
. "$WR_HOME/modules/common.sh"
WR_LHOST="$(wr_pick_lhost || true)"
[[ -z "$WR_LHOST" ]] && wr_warn "lhost not auto-detected; use --lhost if you'll drop payloads"

# ---- report header
{
  echo "# win-recon report"
  echo
  echo "- target:    \`$WR_TARGET\`"
  echo "- stamp:     $STAMP"
  [[ -n "$WR_DOMAIN"   ]] && echo "- domain:    $WR_DOMAIN"
  [[ -n "$WR_USER"     ]] && echo "- user:      $WR_USER"
  [[ -n "$WR_HASH"     ]] && echo "- hash:      ${WR_HASH:0:8}…"
  [[ -n "$WR_PASS"     ]] && echo "- pass:      (set)"
  [[ -n "$WR_HOSTNAME" ]] && echo "- hostname:  $WR_HOSTNAME"
  [[ -n "$WR_LHOST"    ]] && echo "- lhost:     $WR_LHOST:$WR_LPORT"
  echo "- stages:    ${STAGES[*]}"
  echo
} > "$WR_LOOT/REPORT.md"

wr_banner "win-recon  target=$WR_TARGET  stages=[${STAGES[*]}]  loot=$WR_LOOT"

# ---- dependency snapshot (not fatal — modules self-skip)
wr_sect "dependency snapshot"
_deps=( nmap rustscan masscan ncat nc smbclient rpcclient smbmap nxc crackmapexec \
        enum4linux-ng ldapsearch windapsearch kerbrute kinit evil-winrm \
        impacket-GetUserSPNs impacket-GetNPUsers impacket-secretsdump impacket-wmiexec \
        impacket-psexec impacket-ntlmrelayx impacket-smbexec impacket-mssqlclient \
        responder mitm6 bloodhound-python feroxbuster gobuster ffuf nikto whatweb \
        wafw00f sslscan sslyze testssl.sh hashcat john hydra onesixtyone snmpwalk \
        xfreerdp wget curl python3 jq )
missing=()
for b in "${_deps[@]}"; do wr_have "$b" || missing+=("$b"); done
printf '  %-20s %s\n' present "$((${#_deps[@]} - ${#missing[@]}))/${#_deps[@]}"
if (( ${#missing[@]} )); then
  wr_dim "missing: ${missing[*]}"
fi

# ---- stage dispatch
run_stage() {
  local s="$1"
  # 'privesc' alone is ambiguous — ask the user which
  if [[ "$s" == "privesc" ]]; then
    wr_err "stage 'privesc' is ambiguous — use 'privesc-win' or 'privesc-linux'"
    return 1
  fi
  local f="$WR_HOME/modules/${s}.sh"
  [[ -f "$f" ]] || { wr_warn "no module for stage: $s"; return 0; }
  wr_banner "stage: $s"
  wr_log "$s"
  # shellcheck disable=SC1090
  ( . "$WR_HOME/modules/common.sh"; . "$f"; run ) || wr_err "stage $s exited non-zero"
}

for s in "${STAGES[@]}"; do run_stage "$s"; done

wr_banner "done.  loot: $WR_LOOT"
echo "  report: $WR_LOOT/REPORT.md"

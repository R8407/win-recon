# shellcheck shell=bash
# Shared helpers for win-recon modules. Sourced by every module and the main runner.
# Nothing in here should run on source (except trivial var defaults).

: "${WR_HOME:?WR_HOME must be set by the orchestrator}"
: "${WR_TARGET:?WR_TARGET must be set by the orchestrator}"
: "${WR_LOOT:?WR_LOOT must be set by the orchestrator}"
: "${WR_USER:=}"
: "${WR_PASS:=}"
: "${WR_HASH:=}"
: "${WR_DOMAIN:=}"
: "${WR_DC_IP:=}"
: "${WR_HOSTNAME:=}"
: "${WR_WORDLIST:=/usr/share/wordlists/rockyou.txt}"
: "${WR_USERLIST:=/usr/share/wordlists/seclists/Usernames/xato-net-10-million-usernames.txt}"
: "${WR_LHOST:=}"            # tun0 IP, picked up on run
: "${WR_LPORT:=4444}"
: "${WR_TIMEOUT:=5}"         # seconds for raw probes
: "${WR_COLOR:=1}"

# ---------- color ----------
if [[ ${WR_COLOR} == 1 && -t 1 ]]; then
  C_RST=$'\033[0m'
  C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'
  C_BLU=$'\033[34m'; C_MAG=$'\033[35m'; C_CYN=$'\033[36m'
  C_BLD=$'\033[1m';  C_DIM=$'\033[2m'
else
  C_RST=; C_RED=; C_GRN=; C_YEL=; C_BLU=; C_MAG=; C_CYN=; C_BLD=; C_DIM=
fi

wr_banner() { printf '\n%s%s▓▒░ %s ░▒▓%s\n' "$C_BLD" "$C_CYN" "$*" "$C_RST"; }
wr_sect()   { printf '%s[>] %s%s\n'          "$C_BLU" "$*" "$C_RST"; }
wr_ok()     { printf '%s[+] %s%s\n'          "$C_GRN" "$*" "$C_RST"; }
wr_warn()   { printf '%s[!] %s%s\n'          "$C_YEL" "$*" "$C_RST"; }
wr_err()    { printf '%s[-] %s%s\n'          "$C_RED" "$*" "$C_RST"; }
wr_dim()    { printf '%s    %s%s\n'          "$C_DIM" "$*" "$C_RST"; }
wr_cmd()    { printf '%s $ %s%s\n'           "$C_MAG" "$*" "$C_RST"; }

# ---------- logging ----------
# wr_log <service-name> — opens stdout+stderr tee into loot/<service>.log and markdown block
wr_log() {
  local svc="$1"
  mkdir -p "$WR_LOOT"
  : > "$WR_LOOT/$svc.log"
  export WR_CUR_LOG="$WR_LOOT/$svc.log"
  export WR_CUR_SVC="$svc"
}

# wr_run <label> -- <cmd...>  : run cmd, timebox, log stdout/stderr, pretty-print header
wr_run() {
  local label="$1"; shift
  [[ "${1:-}" == "--" ]] && shift
  local log="${WR_CUR_LOG:-/dev/null}"
  {
    printf '\n============================================================\n'
    printf '## %s\n' "$label"
    printf '## $ %s\n' "$*"
    printf '============================================================\n'
  } | tee -a "$log" >/dev/null
  wr_sect "$label"
  wr_cmd "$*"
  # shellcheck disable=SC2068
  if command -v timeout >/dev/null; then
    timeout --kill-after=5s 300s "$@" 2>&1 | tee -a "$log"
  else
    "$@" 2>&1 | tee -a "$log"
  fi
  echo | tee -a "$log" >/dev/null
}

# wr_have <bin> : silent check
wr_have() { command -v "$1" >/dev/null 2>&1; }

# wr_need <bin> [<install-hint>] : returns 0 if present, else warns and returns 1
wr_need() {
  local bin="$1" hint="${2:-}"
  if wr_have "$bin"; then return 0; fi
  wr_warn "missing: $bin${hint:+   ($hint)}"
  return 1
}

# wr_report <section> <body...>  : append to the master markdown report
wr_report() {
  local hdr="$1"; shift
  local md="$WR_LOOT/REPORT.md"
  {
    printf '\n### %s\n' "$hdr"
    printf '%s\n' "$*"
  } >> "$md"
}

# ---------- raw TCP/UDP probes ----------
# wr_tcp_open <host> <port> <timeout>  — returns 0 if 3-way completes
wr_tcp_open() {
  local h="$1" p="$2" t="${3:-$WR_TIMEOUT}"
  # bash /dev/tcp — no deps
  (exec 3<>/dev/tcp/"$h"/"$p") 2>/dev/null &
  local pid=$!
  local waited=0
  while kill -0 $pid 2>/dev/null; do
    sleep 0.2
    waited=$(awk -v w="$waited" 'BEGIN{print w+0.2}')
    awk -v w="$waited" -v t="$t" 'BEGIN{exit !(w>=t)}' && { kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null; return 1; }
  done
  wait $pid; local rc=$?
  (exec 3<&-; exec 3>&-) 2>/dev/null
  return $rc
}

# wr_banner_grab <host> <port> [bytes]
wr_banner_grab() {
  local h="$1" p="$2" bytes="${3:-512}"
  if wr_have ncat; then
    printf '\r\n\r\n' | ncat --wait 2 "$h" "$p" 2>/dev/null | head -c "$bytes"
  elif wr_have nc; then
    printf '\r\n\r\n' | nc -w 2 "$h" "$p" 2>/dev/null | head -c "$bytes"
  else
    (exec 3<>/dev/tcp/"$h"/"$p"; printf '\r\n\r\n' >&3; dd bs=1 count="$bytes" <&3 2>/dev/null; exec 3<&-; exec 3>&-)
  fi
}

# wr_auth_mode: prints one of  anon|user|hash
wr_auth_mode() {
  if [[ -n "$WR_HASH" ]]; then echo hash
  elif [[ -n "$WR_USER" ]]; then echo user
  else echo anon
  fi
}

# nxc shim — nxc or crackmapexec, whichever is installed
wr_nxc_bin() {
  if   wr_have nxc;              then echo nxc
  elif wr_have crackmapexec;     then echo crackmapexec
  elif wr_have cme;              then echo cme
  else return 1
  fi
}

# impacket command shim — handles both "impacket-foo" and "foo.py" and venv install
# usage:  wr_imp secretsdump  <args...>
wr_imp() {
  local tool="$1"; shift
  if   wr_have "impacket-$tool";     then "impacket-$tool"     "$@"
  elif wr_have "$tool.py";           then "$tool.py"           "$@"
  elif wr_have "$tool";              then "$tool"              "$@"
  else wr_warn "impacket $tool not installed"; return 127
  fi
}

# wr_creds_args_nxc  : prints common cred flags for nxc  (-u ... -p/-H ... -d ...)
wr_creds_args_nxc() {
  local out=()
  [[ -n "$WR_USER"   ]] && out+=(-u "$WR_USER")
  if   [[ -n "$WR_HASH" ]]; then out+=(-H "$WR_HASH")
  elif [[ -n "$WR_PASS" ]]; then out+=(-p "$WR_PASS")
  fi
  [[ -n "$WR_DOMAIN" ]] && out+=(-d "$WR_DOMAIN")
  printf '%s\n' "${out[@]}"
}

# wr_pick_lhost : pick first non-loopback IPv4 for payload stagers
wr_pick_lhost() {
  if [[ -n "$WR_LHOST" ]]; then echo "$WR_LHOST"; return; fi
  ip -4 -o addr show scope global 2>/dev/null \
    | awk '{print $2" "$4}' \
    | awk -F'[ /]' '/^(tun|wg|vpn)/{print $2; exit}
                    {ip=$2}
                    END{if(ip!="") print ip}'
}

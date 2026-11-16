# shellcheck shell=bash
# rpc.sh — MSRPC (135/593) + endpoint mapper.
#   L1 banner + rpc-info
#   L2 impacket-rpcdump — pretty endpoint list; reveals dynamic ports often firewalled from nmap
#   L3 msrpc endpoint mapper enumeration via nmap
#   L4 if creds — IOXIDResolver (impacket-rpcmap) for IPv6 trick, lookupsid.py, samrdump.py
run() {
  local T="$WR_TARGET"
  if wr_have nmap; then
    wr_run "L1 nmap msrpc 135/593 default+info" -- \
      nmap -Pn -n -p 135,139,593 --script 'msrpc-enum,rpc-grind,rpcinfo' "$T"
  fi

  # impacket rpcdump — same binary ships under 2 names
  if wr_have impacket-rpcdump; then
    wr_run "L2 impacket-rpcdump (anon)" -- impacket-rpcdump "$T"
  elif wr_have rpcdump.py; then
    wr_run "L2 rpcdump.py (anon)" -- rpcdump.py "$T"
  else
    wr_warn "install impacket: pipx install impacket  (gives rpcdump/lookupsid/samrdump/...)"
  fi

  # authed stuff
  if [[ -n "$WR_USER" ]]; then
    local AUTH="$WR_DOMAIN/$WR_USER"
    local CRED="${WR_PASS:-}"
    [[ -n "$WR_HASH" ]] && CRED=""
    if wr_have impacket-lookupsid; then
      if [[ -n "$WR_HASH" ]]; then
        wr_run "L4 lookupsid.py (hash)" -- impacket-lookupsid -hashes "$WR_HASH" "$AUTH@$T" 20000
      else
        wr_run "L4 lookupsid.py (pass)" -- impacket-lookupsid "$AUTH:$CRED@$T" 20000
      fi
    fi
    if wr_have impacket-samrdump; then
      wr_run "L4 samrdump.py" -- impacket-samrdump "$AUTH:$CRED@$T"
    fi
  fi
  wr_report "rpc" "- rpcdump output: endpoint list, dynamic ports; see rpc.log"
}

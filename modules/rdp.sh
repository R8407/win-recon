# shellcheck shell=bash
# rdp.sh — 3389. Finger NLA / SecLayer / cert, probe for BlueKeep.
run() {
  local T="$WR_TARGET"
  if wr_have nmap; then
    wr_run "L1 nmap rdp info"  -- nmap -Pn -n -p 3389 --script 'rdp-enum-encryption,rdp-ntlm-info,rdp-vuln-ms12-020' "$T"
  fi
  if wr_have rdp-sec-check.pl; then
    wr_run "L2 rdp-sec-check.pl" -- rdp-sec-check.pl "$T"
  fi
  local nxc; nxc="$(wr_nxc_bin)" || true
  if [[ -n "$nxc" && -n "$WR_USER" ]]; then
    local creds=( -u "$WR_USER" )
    [[ -n "$WR_HASH" ]] && creds+=( -H "$WR_HASH" ) || creds+=( -p "$WR_PASS" )
    [[ -n "$WR_DOMAIN" ]] && creds+=( -d "$WR_DOMAIN" )
    wr_run "L4 nxc rdp authed probe + screenshot" -- "$nxc" rdp "$T" "${creds[@]}" --screenshot
  fi
  wr_report "rdp" "- see rdp.log; next step: xfreerdp /u:$WR_USER /p:$WR_PASS /v:$T /dynamic-resolution"
}

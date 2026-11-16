# shellcheck shell=bash
# dns.sh — 53. On a DC, this gives you the AD topology for free.
run() {
  local T="$WR_TARGET"
  local D="${WR_DOMAIN:-}"
  wr_have dig    || { wr_warn "install dnsutils (dig)"; return 0; }

  wr_run "L1 dig version.bind CHAOS" -- dig CHAOS TXT version.bind @"$T"
  wr_run "L1 dig NS @target"         -- dig NS @"$T" "${D:-.}"

  if [[ -n "$D" ]]; then
    wr_run "L2 dig ANY $D"           -- dig ANY @"$T" "$D"
    wr_run "L2 dig AXFR $D"          -- dig AXFR @"$T" "$D"
    wr_run "L2 dig SRV _ldap._tcp.dc._msdcs.$D"       -- dig SRV @"$T" "_ldap._tcp.dc._msdcs.$D"
    wr_run "L2 dig SRV _kerberos._tcp.$D"             -- dig SRV @"$T" "_kerberos._tcp.$D"
    wr_run "L2 dig SRV _gc._tcp.$D"                   -- dig SRV @"$T" "_gc._tcp.$D"
    wr_run "L2 dig SRV _kpasswd._tcp.$D"              -- dig SRV @"$T" "_kpasswd._tcp.$D"
    wr_run "L2 dig TXT $D"                            -- dig TXT @"$T" "$D"
  fi

  if wr_have adidnsdump && [[ -n "$WR_USER" ]]; then
    local args=( -u "$WR_DOMAIN\\$WR_USER" )
    [[ -n "$WR_PASS" ]] && args+=( -p "$WR_PASS" )
    [[ -n "$WR_HASH" ]] && args+=( --hashes "$WR_HASH" )
    wr_run "L3 adidnsdump (authed — adds hidden records)" -- adidnsdump "${args[@]}" "$T"
  fi
  wr_report "dns" "- see dns.log for SRV/AXFR/version.bind"
}

# shellcheck shell=bash
# vulns.sh — fast CVE scanner wall. Unauthenticated by default; some need creds and nxc.
run() {
  local T="$WR_TARGET"
  local nxc; nxc="$(wr_nxc_bin)" || true

  if wr_have nmap; then
    wr_run "MS17-010 EternalBlue"     -- nmap -Pn -n -p 445 --script smb-vuln-ms17-010 "$T"
    wr_run "SMB vuln scripts (all)"   -- nmap -Pn -n -p 139,445 --script 'smb-vuln-*' --script-timeout 60s "$T"
    wr_run "RDP vuln scripts (BlueKeep, MS12-020)" -- nmap -Pn -n -p 3389 --script 'rdp-vuln-*' "$T"
    wr_run "DNS vuln scripts"         -- nmap -Pn -n -p 53 --script 'dns-nsid,dns-random-txid,dns-recursion,dns-zone-transfer' "$T"
    wr_run "HTTP vuln sweep (open set)" -- bash -c '
      p=$(cat "$WR_LOOT/open_ports.txt" 2>/dev/null | paste -sd, -)
      [ -z "$p" ] && exit 0
      nmap -Pn -n -p "$p" --script "default,vuln,safe" --script-timeout 90s "'"$T"'"
    '
  fi

  if [[ -n "$nxc" ]]; then
    wr_run "nxc smb -M ms17-010"      -- "$nxc" smb "$T" -u '' -p '' -M ms17-010
    wr_run "nxc smb -M smbghost"      -- "$nxc" smb "$T" -u '' -p '' -M smbghost
    wr_run "nxc smb -M zerologon"     -- "$nxc" smb "$T" -u '' -p '' -M zerologon
    wr_run "nxc smb -M printnightmare" -- "$nxc" smb "$T" -u '' -p '' -M printnightmare
    wr_run "nxc smb -M petitpotam"    -- "$nxc" smb "$T" -u '' -p '' -M petitpotam
    [[ -n "$WR_USER" ]] && {
      local creds=( -u "$WR_USER" )
      [[ -n "$WR_HASH" ]] && creds+=( -H "$WR_HASH" ) || creds+=( -p "$WR_PASS" )
      [[ -n "$WR_DOMAIN" ]] && creds+=( -d "$WR_DOMAIN" )
      wr_run "nxc smb -M nopac (authed)"      -- "$nxc" smb "$T" "${creds[@]}" -M nopac
      wr_run "nxc smb -M coerce_plus (authed)" -- "$nxc" smb "$T" "${creds[@]}" -M coerce_plus
    }
  fi

  # EternalBlue POC pointer
  wr_dim "EternalBlue PoC:   use scripts/eternalblue_<arch>_<ver>.py from  https://github.com/3ndG4me/AutoBlue-MS17-010"

  wr_report "vulns" "- grep smb.log / vulns.log for 'VULNERABLE' lines"
}

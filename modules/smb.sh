# shellcheck shell=bash
# smb.sh — SMB (139/445).
#   L1  banner, signing, dialect, SMBv1, null-session   (nxc smb / nmap scripts)
#   L2  smbclient -L, rpcclient enum (lsaenumsid/queryuser/samlookupnames) via NULL
#   L3  enum4linux-ng  (users/groups/shares/password-policy)
#   L4  authed:  shares read/write, spider_plus, dpapi, loot, group-members
#   L5  CVE auto-check: MS17-010, SMBGhost (CVE-2020-0796), smb-vuln scripts
run() {
  local T="$WR_TARGET"
  local D="${WR_DOMAIN:-WORKGROUP}"
  local nxc; nxc="$(wr_nxc_bin)" || true
  local open; open="$(sort -nu "$WR_LOOT/open_ports.txt" 2>/dev/null)"
  # if neither 139 nor 445 is detected open at all, still try — this is CTF, trust-no-one
  if ! grep -qE '^(139|445)$' <<<"$open"; then
    wr_warn "neither 139 nor 445 showed open — probing anyway (CTF firewall tricks)"
  fi

  # --------- L1 banner / signing / dialect ---------
  if [[ -n "$nxc" ]]; then
    wr_run "L1  nxc smb banner (--shares w/ null)" -- \
      "$nxc" smb "$T" --shares -u '' -p ''
    wr_run "L1  nxc smb null-session user enum (--users --rid-brute 2000)" -- \
      "$nxc" smb "$T" -u '' -p '' --users
    wr_run "L1  nxc smb rid-brute 1..5000  (null)" -- \
      "$nxc" smb "$T" -u '' -p '' --rid-brute 5000
    wr_run "L1  nxc smb pass-policy (null)" -- \
      "$nxc" smb "$T" -u '' -p '' --pass-pol
    wr_run "L1  nxc smb loggedon-users (null)" -- \
      "$nxc" smb "$T" -u '' -p '' --loggedon-users
  else
    wr_warn "install nxc (netexec) for best SMB enum:  pipx install netexec   OR  apt install netexec"
  fi

  # nmap SMB scripts — belt & suspenders
  if wr_have nmap; then
    wr_run "L1  nmap smb-protocols + smb-security-mode + smb2-security-mode + smb-os-discovery" -- \
      nmap -Pn -n -p 139,445 \
        --script "smb-protocols,smb-security-mode,smb2-security-mode,smb-os-discovery,smb-enum-shares,smb2-time" \
        "$T"
  fi

  # --------- L2 smbclient / rpcclient null-session ---------
  if wr_have smbclient; then
    wr_run "L2  smbclient -L  (null)" -- smbclient -N -L "//$T/" -g
    wr_run "L2  smbclient -L  (guest)" -- smbclient -L "//$T/" -U 'guest%'
  fi
  if wr_have rpcclient; then
    wr_run "L2  rpcclient srvinfo (null)" -- rpcclient -U '' -N -c 'srvinfo' "$T"
    wr_run "L2  rpcclient enumdomusers (null)" -- rpcclient -U '' -N -c 'enumdomusers' "$T"
    wr_run "L2  rpcclient enumdomgroups (null)" -- rpcclient -U '' -N -c 'enumdomgroups' "$T"
    wr_run "L2  rpcclient querydominfo (null)" -- rpcclient -U '' -N -c 'querydominfo' "$T"
    wr_run "L2  rpcclient getdompwinfo (null)" -- rpcclient -U '' -N -c 'getdompwinfo' "$T"
    wr_run "L2  rpcclient netshareenumall (null)" -- rpcclient -U '' -N -c 'netshareenumall' "$T"
    wr_run "L2  rpcclient lsaenumsid + rid lookup (null)" -- \
      rpcclient -U '' -N -c 'lsaenumsid; lookupsids S-1-5-21-* ' "$T"
  fi
  if wr_have smbmap; then
    wr_run "L2  smbmap null-session"       -- smbmap -H "$T" -u 'null' -p ''
    wr_run "L2  smbmap guest"              -- smbmap -H "$T" -u 'guest' -p ''
  fi

  # --------- L3 enum4linux-ng ---------
  if wr_have enum4linux-ng; then
    wr_run "L3  enum4linux-ng -A" -- enum4linux-ng -A -oY "$WR_LOOT/enum4linux-ng.yaml" "$T"
  elif wr_have enum4linux; then
    wr_run "L3  enum4linux -a" -- enum4linux -a "$T"
  else
    wr_warn "install enum4linux-ng:  pipx install enum4linux-ng"
  fi

  # --------- L4 authed ---------
  if [[ -n "$WR_USER" && ( -n "$WR_PASS" || -n "$WR_HASH" ) ]]; then
    if [[ -n "$nxc" ]]; then
      local creds=( -u "$WR_USER" )
      [[ -n "$WR_HASH" ]] && creds+=( -H "$WR_HASH" ) || creds+=( -p "$WR_PASS" )
      [[ -n "$WR_DOMAIN" ]] && creds+=( -d "$WR_DOMAIN" )

      wr_run "L4  nxc smb authed banner + shares"        -- "$nxc" smb "$T" "${creds[@]}" --shares
      wr_run "L4  nxc smb --users (authed)"              -- "$nxc" smb "$T" "${creds[@]}" --users
      wr_run "L4  nxc smb --groups (authed)"             -- "$nxc" smb "$T" "${creds[@]}" --groups
      wr_run "L4  nxc smb --loggedon-users (authed)"     -- "$nxc" smb "$T" "${creds[@]}" --loggedon-users
      wr_run "L4  nxc smb --sessions (authed)"           -- "$nxc" smb "$T" "${creds[@]}" --sessions
      wr_run "L4  nxc smb --pass-pol (authed)"           -- "$nxc" smb "$T" "${creds[@]}" --pass-pol
      wr_run "L4  nxc smb --local-auth check"            -- "$nxc" smb "$T" "${creds[@]}" --local-auth
      wr_run "L4  nxc smb -M spider_plus (readable loot)" -- "$nxc" smb "$T" "${creds[@]}" -M spider_plus
      wr_run "L4  nxc smb -M gpp_autologin"              -- "$nxc" smb "$T" "${creds[@]}" -M gpp_autologin
      wr_run "L4  nxc smb -M gpp_password"               -- "$nxc" smb "$T" "${creds[@]}" -M gpp_password
      wr_run "L4  nxc smb -M coerce_plus (petitpotam/printerbug probe)" -- \
        "$nxc" smb "$T" "${creds[@]}" -M coerce_plus
      wr_run "L4  nxc smb -M zerologon (safe check)"     -- "$nxc" smb "$T" "${creds[@]}" -M zerologon
      wr_run "L4  nxc smb -M nopac (safe check)"         -- "$nxc" smb "$T" "${creds[@]}" -M nopac
      wr_run "L4  nxc smb -M petitpotam (safe check)"    -- "$nxc" smb "$T" "${creds[@]}" -M petitpotam
      wr_run "L4  nxc smb -M printnightmare (safe check)"-- "$nxc" smb "$T" "${creds[@]}" -M printnightmare
    fi
    if wr_have smbmap; then
      local sm=( -H "$T" -u "$WR_USER" )
      [[ -n "$WR_PASS" ]] && sm+=( -p "$WR_PASS" )
      [[ -n "$WR_HASH" ]] && sm+=( -p "$WR_HASH" )
      [[ -n "$WR_DOMAIN" ]] && sm+=( -d "$WR_DOMAIN" )
      wr_run "L4  smbmap -R  (recursive dir listing of readable shares)" -- smbmap "${sm[@]}" -R
    fi
  fi

  # --------- L5 known CVE auto-check (always) ---------
  if wr_have nmap; then
    wr_run "L5  nmap smb-vuln-ms17-010" -- nmap -Pn -n -p 445 --script smb-vuln-ms17-010 "$T"
    wr_run "L5  nmap smb-vuln scripts (all)" -- nmap -Pn -n -p 139,445 --script 'smb-vuln-*' "$T"
  fi
  if [[ -n "$nxc" ]]; then
    wr_run "L5  nxc smb -M ms17-010" -- "$nxc" smb "$T" -u '' -p '' -M ms17-010
    wr_run "L5  nxc smb -M smbghost" -- "$nxc" smb "$T" -u '' -p '' -M smbghost
  fi

  wr_report "smb" "- see smb.log + enum4linux-ng.yaml"
}

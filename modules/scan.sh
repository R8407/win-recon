# shellcheck shell=bash
# scan.sh — port discovery.
#   L1: nmap top-ports fast                        (-T4 --top-ports 1000)
#   L2: full tcp sweep                             (-p-)
#   L3: UDP top 100
#   L4: forced probe against config/ports.conf — bash /dev/tcp, nmap -Pn -sT, so even if nmap
#       flagged "closed" or didn't scan the port, we try the service anyway. Any port that gives
#       a TCP handshake or a service banner lands in open_forced.txt and the per-service
#       modules will key off that file.
#   L5: version + default-script scan on everything that answered

run() {
  local T="$WR_TARGET" out="$WR_LOOT"
  local open_nmap="$out/open_ports_nmap.txt"
  local open_forced="$out/open_ports_forced.txt"
  local open_all="$out/open_ports.txt"

  : > "$open_nmap" ; : > "$open_forced"

  # --------- L1 fast TCP ---------
  if wr_need nmap; then
    wr_run "L1  nmap top-1000 tcp (-T4 -Pn -n)" -- \
      nmap -Pn -n -T4 --top-ports 1000 --open --min-rate 1000 -oA "$out/nmap_top1000" "$T"
    # --------- L2 full TCP ---------
    wr_run "L2  full tcp sweep (-p-  --min-rate 2000)" -- \
      nmap -Pn -n -T4 -p- --open --min-rate 2000 -oA "$out/nmap_fulltcp" "$T"
    # --------- L3 UDP top-100 ---------
    wr_run "L3  udp top-100 (-sU)" -- \
      nmap -Pn -n -sU --top-ports 100 --open --min-rate 1000 -oA "$out/nmap_udp" "$T"
    # harvest open ports
    awk '/^[0-9]+\/tcp +open/{split($1,a,"/"); print a[1]}' "$out/nmap_fulltcp.nmap" "$out/nmap_top1000.nmap" 2>/dev/null \
      | sort -nu > "$open_nmap"
  else
    wr_warn "nmap not installed — skipping L1-L3; forced probe may still find things"
    : > "$out/nmap_fulltcp.nmap"
  fi

  # --------- rustscan / masscan (optional accelerators) ---------
  if wr_have rustscan; then
    wr_run "L1b rustscan accel (-u 5000 -b 2500)" -- \
      rustscan -a "$T" -u 5000 -b 2500 --accessible -- -Pn
  fi

  # --------- L4 forced-probe (ignores nmap "closed") ---------
  wr_sect "L4  forced probe against config/ports.conf  (ignores nmap state)"
  local total=0 opened=0
  while read -r line; do
    [[ -z "$line" || "$line" =~ ^# ]] && continue
    local port proto svc
    read -r port proto svc <<<"$line"
    [[ "$proto" != "tcp" ]] && continue   # L4 TCP only; UDP needs service-specific probes
    total=$((total+1))
    if wr_tcp_open "$T" "$port" 2; then
      opened=$((opened+1))
      printf '%s\t%s\t%s\n' "$port" "$proto" "$svc" >> "$open_forced"
      printf '  %s[+] %-5s %-4s %-20s%s banner: ' "$C_GRN" "$port" "$proto" "$svc" "$C_RST"
      wr_banner_grab "$T" "$port" 160 | tr -d '\0' | tr '\r' ' ' | tr '\n' ' ' | head -c 140
      printf '\n'
      {
        printf '[+] %s/%s  %s\n' "$port" "$proto" "$svc"
        printf '    banner: '
        wr_banner_grab "$T" "$port" 320 | tr -d '\0' | tr '\r' ' ' | tr '\n' ' ' | head -c 300
        printf '\n'
      } >> "$WR_CUR_LOG"
    fi
  done < "$WR_HOME/config/ports.conf"
  wr_ok "forced probe: $opened/$total ports responded"

  # --------- merge → open_ports.txt ---------
  { awk '{print $1}' "$open_forced" ; cat "$open_nmap"; } 2>/dev/null | sort -nu > "$open_all"
  wr_ok "merged open tcp ports → $open_all  ($(wc -l < "$open_all") total)"

  # --------- L5 version + default scripts on everything ---------
  if wr_have nmap && [[ -s "$open_all" ]]; then
    local ports; ports="$(paste -sd, "$open_all")"
    wr_run "L5  version + default scripts on open set" -- \
      nmap -Pn -n -sV -sC -O --version-all -p "$ports" --min-rate 1000 \
           -oA "$out/nmap_versions" "$T"
    wr_run "L5  vuln scripts on open set" -- \
      nmap -Pn -n -sV --script 'default,vuln,safe' -p "$ports" \
           --script-timeout 60s --min-rate 1000 \
           -oA "$out/nmap_vuln" "$T"
  fi

  # --------- helpers for other modules ---------
  _wr_svc_from_forced() {
    local svc="$1"
    awk -v s="$svc" '$3==s{print $1}' "$WR_LOOT/open_ports_forced.txt" 2>/dev/null
  }

  # markdown summary
  {
    echo
    echo "- open tcp ports: \`$(paste -sd, "$open_all" 2>/dev/null)\`"
    echo "- forced-probed open: \`$(awk '{print $1}' "$open_forced" | paste -sd, -)\`"
  } | tee -a "$WR_LOOT/REPORT.md" >/dev/null
  wr_report "scan" "see nmap_*.nmap and open_ports.txt"
}

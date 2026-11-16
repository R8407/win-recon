# shellcheck shell=bash
# web.sh — iterates over any HTTP(S) port that appeared open (forced or nmap).
run() {
  local T="$WR_TARGET"
  local open; open="$(cat "$WR_LOOT/open_ports.txt" 2>/dev/null)"
  local ports=()
  for p in 80 81 443 591 2082 2083 2086 2087 2095 2096 3000 5000 5601 7000 7001 7002 7474 8000 8008 8080 8081 8086 8088 8089 8090 8140 8172 8443 8530 8531 8834 8888 9000 9090 9091 9200 9443 9999 10000; do
    if grep -qx "$p" <<<"$open" || wr_tcp_open "$T" "$p" 2; then ports+=("$p"); fi
  done
  [[ ${#ports[@]} -eq 0 ]] && { wr_warn "no http ports responded"; return 0; }
  wr_ok "web ports to enum: ${ports[*]}"

  for p in "${ports[@]}"; do
    local scheme=http; [[ $p == 443 || $p == 8443 || $p == 9443 || $p == 10443 ]] && scheme=https
    local url="$scheme://$T:$p/"
    wr_sect "---------- $url ----------"

    wr_have curl      && wr_run "L1 curl -sIk headers"      -- curl -sIk --max-time 8 "$url"
    wr_have whatweb   && wr_run "L1 whatweb"                -- whatweb -a 3 "$url"
    wr_have wafw00f   && wr_run "L1 wafw00f"                -- wafw00f -a "$url"

    if wr_have nmap; then
      wr_run "L2 nmap http scripts"                         -- \
        nmap -Pn -n -p "$p" --script 'http-title,http-headers,http-methods,http-robots.txt,http-shellshock,http-webdav-scan,http-enum,http-ntlm-info,http-iis-webdav-vuln' "$T"
    fi

    if wr_have feroxbuster; then
      wr_run "L3 feroxbuster (common.txt, 50-conc)"         -- \
        feroxbuster -k -u "$url" -w /usr/share/wordlists/dirb/common.txt -t 50 \
        -x php,aspx,asp,html,txt,bak,config,xml -s 200,204,301,302,307,401,403 \
        -o "$WR_LOOT/web_${p}_ferox.txt" --quiet
    elif wr_have ffuf; then
      wr_run "L3 ffuf -w common"                            -- \
        ffuf -c -s -u "${url}FUZZ" -w /usr/share/wordlists/dirb/common.txt -mc 200,204,301,302,307,401,403 -o "$WR_LOOT/web_${p}_ffuf.json"
    elif wr_have gobuster; then
      wr_run "L3 gobuster dir"                              -- \
        gobuster dir -k -u "$url" -w /usr/share/wordlists/dirb/common.txt -t 50 -o "$WR_LOOT/web_${p}_gobuster.txt"
    else
      wr_warn "install one of: feroxbuster | ffuf | gobuster"
    fi

    wr_have nikto && wr_run "L4 nikto"                      -- nikto -h "$url" -maxtime 90s -o "$WR_LOOT/web_${p}_nikto.txt"

    # IIS short-name
    if wr_have python3; then
      wr_dim "tip: IIS tilde short-name via https://github.com/irsdl/IIS-ShortName-Scanner  — manually if interesting"
    fi
  done

  wr_report "web" "- per-port output: web_<port>_* in loot"
}

# shellcheck shell=bash
# smtp.sh — 25/465/587. User enum via VRFY/EXPN/RCPT; relay check.
run() {
  local T="$WR_TARGET"
  for p in 25 465 587 2525; do
    if wr_tcp_open "$T" "$p" 2; then
      wr_run "L1 smtp banner :$p" -- bash -c "echo 'QUIT' | nc -w 3 '$T' '$p' 2>/dev/null || true"
      wr_have nmap && wr_run "L1 nmap smtp :$p" -- nmap -Pn -n -p "$p" --script 'smtp-commands,smtp-enum-users,smtp-open-relay,smtp-vuln-cve2010-4344' "$T"
      wr_have smtp-user-enum && wr_run "L2 smtp-user-enum VRFY xato" -- \
        smtp-user-enum -M VRFY -U "${WR_USERLIST:-/usr/share/seclists/Usernames/xato-net-10-million-usernames.txt}" -t "$T" -p "$p"
    fi
  done
  wr_report "smtp" "- see smtp.log"
}

# shellcheck shell=bash
# ftp.sh — 21 (and tftp/69 as a bonus).
run() {
  local T="$WR_TARGET"
  if wr_tcp_open "$T" 21 2; then
    wr_have nmap && wr_run "L1 nmap ftp" -- nmap -Pn -n -p 21 --script 'ftp-anon,ftp-syst,ftp-bounce,ftp-vsftpd-backdoor,ftp-proftpd-backdoor' "$T"
    if wr_have ftp; then
      wr_run "L2 ftp anonymous ls" -- bash -c "echo -e 'user anonymous anon\nls -la\nbye' | ftp -n -v '$T' || true"
    fi
    if wr_have lftp; then
      wr_run "L2 lftp anon mirror root" -- lftp -u anonymous, "$T" -e 'set net:timeout 8; nlist / ; quit'
    fi
  fi
  # tftp — Windows WDS, cctv, printers
  if wr_have tftp; then
    wr_run "L1 tftp '?get /etc/passwd' quick probe" -- \
      bash -c "echo -e 'status\nquit' | tftp '$T' || true"
  fi
  wr_report "ftp" "- see ftp.log"
}

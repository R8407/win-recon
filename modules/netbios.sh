# shellcheck shell=bash
# netbios.sh — 137/UDP + 138. Grabs the Windows computer name + workgroup/domain.
run() {
  local T="$WR_TARGET"
  if wr_have nbtscan;   then wr_run "L1 nbtscan"      -- nbtscan -v "$T"; fi
  if wr_have nmblookup; then wr_run "L1 nmblookup -A" -- nmblookup -A "$T"; fi
  if wr_have nmap; then
    wr_run "L1 nmap nbstat"  -- nmap -Pn -n -sU -p 137 --script nbstat "$T"
  fi
  wr_report "netbios" "- see netbios.log for computer name / domain"
}

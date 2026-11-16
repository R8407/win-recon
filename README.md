# win-recon

Opinionated, modular Windows / AD CTF recon → exploit → privesc driver, built to be fired from a Kali VM against a single target. Each stage escalates in depth, so you can rerun with newly found creds and get deeper enumeration without re-running the fast stuff.

Short pitch:

- **Trusts no-one about ports.** Every stage probes a curated Windows service port list regardless of what `nmap` says. If a TCP handshake completes, we try to speak the protocol.
- **Progressive levels per service.** L1 banner → L2 anon enum → L3 wordlist/null-session enum → L4 authed enum → L5 known-CVE auto-check.
- **One output tree per run.** `loot/<target>/<stamp>/<stage>.log` plus `REPORT.md`. `loot/<target>/latest` symlinks to the newest run.
- **Credentials flow forward.** Users/hashes harvested at L2/L3 are written to `users.txt` / `asrep.hashes` / `kerb.hashes`, which later stages pick up automatically.

## Install (Kali VM)

```sh
# clone or rsync to the Kali VM
rsync -av ~/Workspace/CTF/win-recon/ kali@<kali-ip>:/opt/win-recon/

# on the Kali VM, one-shot install of all deps
sudo /opt/win-recon/bin/install-kali-deps.sh
```

Everything degrades gracefully if a tool is missing — the dependency snapshot at startup tells you what's absent.

## Usage

```sh
./winrecon.sh -t 10.10.10.10                          # default = all unauth stages
./winrecon.sh -t 10.10.10.10 fast                     # scan+smb+rpc+ldap+kerberos+dns+winrm+rdp
./winrecon.sh -t 10.10.10.10 scan                     # just port discovery
./winrecon.sh -t 10.10.10.10 -d htb.local kerberos    # kerbrute+AS-REP once you know the realm
./winrecon.sh -t 10.10.10.10 -d htb.local -u user -p 'Password1' authed   # authed deep enum + AD chain
./winrecon.sh -t 10.10.10.10 -d htb.local -u user -H :<ntlm> authed       # same, pass-the-hash
./winrecon.sh -t 10.10.10.10 privesc                  # fetches winPEAS / PowerUp / Potatoes / mimikatz
```

### Stage reference

| Stage | What it does |
|-------|-------------|
| `scan` | nmap top-1000 → full TCP → UDP top-100 → **forced probe of every port in `config/ports.conf`** (ignores nmap "closed") → version+vuln scripts on the merged open set |
| `smb` | nxc smb (shares, users, rid-brute, pass-pol, loggedon), smbclient/rpcclient null, enum4linux-ng, authed spider_plus + loot modules (gpp_autologin, gpp_password, coerce_plus, zerologon, nopac, petitpotam, printnightmare, ms17-010, smbghost) |
| `rpc` | rpcdump, nmap msrpc enum, lookupsid, samrdump |
| `netbios` | nbtscan, nmblookup, nmap nbstat |
| `ldap` | anon rootDSE + full user/computer/group dumps + AS-REP-able + SPN'd queries; authed nxc ldap modules (user-desc, whoami, laps, maq, adcs, group-mem); bloodhound-python `-c All` |
| `kerberos` | ntp skew, kerbrute userenum, GetNPUsers AS-REP, authed GetUserSPNs kerberoast |
| `dns` | version.bind, NS/ANY/AXFR, `_msdcs` SRV topology, adidnsdump authed |
| `winrm` | ntlm info, nxc auth test, prints `evil-winrm` next-step |
| `rdp` | NLA/encryption probe, nxc rdp screenshot |
| `mssql` | nmap ms-sql scripts, nxc mssql anon/sa, authed xp_cmdshell / mssql_priv |
| `web` | per-http-port: curl headers, whatweb, wafw00f, nmap http scripts, feroxbuster/ffuf/gobuster, nikto |
| `smtp` | banner, nmap scripts, smtp-user-enum VRFY |
| `ftp` | nmap scripts (anon/vsftpd/proftpd backdoors), anon list; tftp probe |
| `vulns` | MS17-010, SMBGhost, Zerologon, PrintNightmare, PetitPotam, nopac, nmap vuln scripts across the whole open set |
| `ad` | password spray (safe), AS-REP, kerberoast, bloodhound (via ldap), delegation, nopac, certipy ADCS, zerologon, coerce, DCSync via nxc `--ntds` / `secretsdump` |
| `privesc-win` | downloads winPEAS/PowerUp/PowerView/Mimikatz/SharpHound/SharpUp/Seatbelt/Rubeus/PrintSpoofer/GodPotato/SigmaPotato/RunasCs/nc.exe/chisel/accesschk/procdump and prints delivery one-liners (HTTP, SMB, certutil, IEX) |
| `privesc-linux` | downloads linPEAS/LES/LinEnum/pspy{32,64}/traitor/CDK/socat-static/ncat-static/busybox/chisel + kernel-exploit sources (DirtyPipe/DirtyCow/PwnKit/OverlayFS/sudoedit) and prints curl\|sh one-liners |

### Output

```
loot/<target>/<stamp>/
├── REPORT.md               # human-readable summary; each stage appends
├── open_ports.txt          # merged open TCP
├── open_ports_nmap.txt     # nmap's own list
├── open_ports_forced.txt   # ports that answered our forced probe (even if nmap said closed)
├── nmap_{top1000,fulltcp,udp,versions,vuln}.{nmap,gnmap,xml}
├── enum4linux-ng.yaml
├── users.txt               # harvested principals — fed to kerberos/ad stages
├── kerbrute_valid.txt      # confirmed-valid principals
├── asrep.hashes            # for  hashcat -m 18200
├── kerb.hashes             # for  hashcat -m 13100
├── bloodhound/*.json(.zip) # import into BloodHound-CE
├── certipy/
├── dcsync.*                # NTDS.dit secrets if DA
├── scan.log  smb.log  rpc.log  ...  (full tool output per stage)
└── web_<port>_{ferox,ffuf,gobuster,nikto}.txt
```

### Typical flow

1. **Day 1 unauth.** `./winrecon.sh -t T all` — scan + enumerate everything unauth.  
   Reads: SMB null-session, LDAP anon, RPC endpoint map, DNS SRV records, kerbrute userenum, AS-REP without creds.
2. **Found a cred.** Rerun `authed` with `-u/-p` or `-u/-H`. This covers 90% of HTB-style AD boxes:
   - LDAP authed → BloodHound-ready zip
   - Kerberoast
   - Delegation / RBCD enum
   - nopac + ADCS + Zerologon
   - DCSync if your creds reach replication rights
3. **Have a shell on the box.** OS-specific:
   - Windows: `./winrecon.sh -t T privesc-win` → bundle in `payloads/privesc-win/`
   - Linux: `./winrecon.sh -t T privesc-linux` → bundle in `payloads/privesc-linux/`
   Each prints HTTP / SMB / certutil / curl one-liners you paste into the shell. Both drop payloads on your attacker host, you serve, target pulls.

**New-CVE exploits in `payloads/{1-9}-*/` are NOT auto-run by winrecon.sh.** The orchestrator stays recon + the vetted CVE auto-checks it originally shipped (MS17-010, SMBGhost, Zerologon, PrintNightmare, PetitPotam, nopac, ADCS ESC, AS-REP/kerberoast/DCSync — in `vulns`, `ad`, `smb` modules). After the report fingerprints a target, you fire the matching exploit from the right bucket manually; see `payloads/INVENTORY.md` for the lookup table.

### Known-vuln auto-matrix

| CVE | Vuln | Check from stage |
|-----|------|------------------|
| MS17-010 | EternalBlue | `smb`, `vulns` |
| CVE-2020-0796 | SMBGhost | `smb`, `vulns` |
| CVE-2020-1472 | Zerologon | `ad`, `vulns` |
| CVE-2021-1675/34527 | PrintNightmare | `smb`, `vulns` |
| CVE-2021-36942 | PetitPotam | `smb`, `vulns`, `ad` |
| CVE-2021-42278/42287 | nopac / sAMAccountName | `ad`, `vulns` |
| ESC1-ESC11 | ADCS | `ad` (certipy find --vulnerable) |

### Why not autorecon / nmapAutomator?

Those are generic. This one is Windows/AD-specific and knows how to:
- Forced-probe dynamic MSRPC ports (49152–49675) even when nmap marks them filtered.
- Pass creds forward through stages (`-u`/`-H` carries into every nxc call).
- Auto-fetch and serve the Windows-side payload bundle so you don't go hunting for release URLs mid-engagement.
- Auto-pick `tun0` / `wg0` for `--lhost`.

### Reference material baked into the design

Mapped against your Obsidian structure:

- `CPTS-Field-Manual-main/🟢 1. Information Gathering ✔️/🟣 1. Service Enumeration ✔️/🔵 1. Services ✔️/` — port 21–5985 playbooks → scan/smb/rpc/ldap/kerberos/winrm/rdp/mssql modules
- `CPTS-Field-Manual-main/🟢 1. Information Gathering ✔️/🟣 4. Active Directory Enumeration✔️/` → ldap/kerberos/ad modules
- `CPTS-Field-Manual-main/🟢 3. Exploitation/🟣 4. Active Directory Attacks/` → ad/vulns modules
- `CPTS-Field-Manual-main/🟢 4. Post-Exploitation ✔️/🟣 3. Windows Post Exploitation/🔵 3. Privilege Escalation/` → privesc payload bundle
- `hacktricks/src/network-services-pentesting/*.md` → per-service module command picks
- `navi-cheats/Pentest_cheats/windows_privesc.cheat` → privesc.sh one-liners

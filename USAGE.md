# winrecon.sh — syntax quickref

Full docs in `README.md`. Full help: `./winrecon.sh -h`. This file is syntax only.

## Shape

```
./winrecon.sh -t <ip|host> [options] <stage> [stage ...]
```

- `-t HOST` is the only required flag.
- Stages run in the order given. With no stages, defaults to `all` (unauth sweep).
- Loot lands in `loot/<target>/<stamp>/`; `loot/<target>/latest` symlinks newest run.

## Options

| Flag | Purpose |
|------|---------|
| `-u USER`  | username (local or domain) |
| `-p PASS`  | password |
| `-H HASH`  | NTLM hash (`LM:NT` or `:NT`) |
| `-d DOMAIN`| AD domain (e.g. `htb.local`) |
| `--dc IP`  | DC IP if different from `-t` |
| `--name HOST` | explicit computer name |
| `--lhost IP` | attacker IP for payload stagers (auto-detects tun0/wg0) |
| `--lport N`  | stager port (default 4444) |
| `--wl FILE`  | password wordlist override |
| `--ul FILE`  | userlist override |
| `--no-color` | disable color |
| `--out DIR`  | override loot root |

## Stage names

| Group | Expands to |
|-------|-----------|
| `all`    | `scan smb rpc netbios ldap kerberos dns winrm rdp mssql web smtp ftp vulns` |
| `fast`   | `scan smb rpc ldap kerberos dns winrm rdp` |
| `authed` | `scan ldap kerberos smb rpc ad winrm mssql vulns`  (needs `-u/-p` or `-H`) |

Individual stages: `scan smb rpc netbios ldap kerberos dns winrm rdp mssql web smtp ftp vulns ad privesc-win privesc-linux`.

> `privesc` on its own is rejected as ambiguous — use `privesc-win` or `privesc-linux`.

## Common invocations

```sh
# Day-1 unauth sweep
./winrecon.sh -t 10.10.10.10

# Just the discovery (port scan + forced-probe)
./winrecon.sh -t 10.10.10.10 scan

# Fast triage (skip web/smtp/ftp/vulns)
./winrecon.sh -t 10.10.10.10 fast

# Found a cred — rerun authed stages
./winrecon.sh -t 10.10.10.10 -d htb.local -u alice -p 'Pass!' authed

# Pass-the-hash variant
./winrecon.sh -t 10.10.10.10 -d htb.local -u alice -H :31d6cfe0d16ae931b73c59d7e0c089c0 authed

# Target a single stage with creds (e.g. redo kerberos+ad after new user found)
./winrecon.sh -t 10.10.10.10 -d htb.local -u bob -p 'x' kerberos ad

# Point at a specific DC when target != DC
./winrecon.sh -t 10.10.10.10 --dc 10.10.10.5 -d htb.local ldap kerberos

# Override wordlists (if you ran bin/fetch-wordlists.sh)
./winrecon.sh -t 10.10.10.10 -d htb.local \
    --wl ./wordlists/common-passwords-10k.txt \
    --ul ./wordlists/xato-10m.txt \
    kerberos

# Privesc payload bundles (OS-specific)
./winrecon.sh -t 10.10.10.10 privesc-win
./winrecon.sh -t 10.10.10.10 privesc-linux
```

## First-time setup on Kali

```sh
sudo ./bin/install-kali-deps.sh       # apt + pipx: nxc, certipy, bloodhound, kerbrute...
./bin/fetch-wordlists.sh              # optional — mirrors rockyou + seclists into ./wordlists/
```

## Output layout

```
loot/<target>/<stamp>/
├── REPORT.md               human-readable, each stage appends
├── open_ports.txt          merged open TCP
├── open_ports_forced.txt   forced-probe hits (ignores nmap "closed")
├── nmap_{top1000,fulltcp,udp,versions,vuln}.{nmap,gnmap,xml}
├── enum4linux-ng.yaml
├── users.txt               harvested principals — fed forward to kerberos/ad
├── asrep.hashes            for  hashcat -m 18200
├── kerb.hashes             for  hashcat -m 13100
├── bloodhound/*.zip        import into BloodHound-CE
├── certipy/                ADCS enum output
├── dcsync.*                NTDS secrets if DA
└── <stage>.log             raw tool output per stage
```

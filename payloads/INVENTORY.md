# payloads/ — status inventory

Snapshot after `bin/clone-all.sh` + `bin/prep-all.sh`. Status legend:

- ✅ **ready**  — can run from this host or already builds on this host
- 🧰 **kali**   — repo cloned + `build-kali.sh` stub written; compile on your Kali VM (`sudo apt install mingw-w64 mono-devel dotnet-sdk-8.0` etc.)
- ⚠️ **partial** — present but with a caveat (listed in notes)
- ❌ **todo**   — missing / needs manual action

Dir numbering is the priv matrix from `notes/exploit-inventory.md`.

## 1-attacker-unauth  — 🔵 pre-auth remote RCE, run from Kali

| Status | Project | Lang | Preparedness |
|---|---|---|---|
| ✅ | `wp2shell-poc` | Python / pyproject | `.venv/` installed, run `.venv/bin/python wp2shell.py` |
| ✅ | `CVE-2026-63077` (TeamCity, sfewer-r7) | Python stdlib | `python3 CVE-2026-63077.py <url>` — tested help |
| ✅ | `watchTowr-vs-Citrix-Netscaler-...-CVE-2026-8452` | Python (pwntools+capstone+requests) | `.venv/` installed, tested banner |
| ✅ | `SCCM-CVE-2026-47301-...` | **C# .NET** | 🧰 build-kali.sh (`dotnet build` or `msbuild`); after build run `C1_AFW.exe` from Kali |
| ✅ | `php2shell` | Python stdlib | run directly: `python3 tools/php2shell_ui.py` (stdlib only, no venv needed) |
| ✅ | `msf-modules/checkpoint-cve-2026-16232_...rb` | Ruby MSF module | drop into `~/.msf4/modules/exploits/linux/misc/` → `reload_all` |
| ✅ | `msf-modules/teamcity-cve-2026-63077_...rb` | Ruby MSF module | drop into `~/.msf4/modules/exploits/multi/http/` → `reload_all` |

## 2-attacker-authed  — 🟡 needs AD creds / backup-share read

| Status | Project | Lang | Preparedness |
|---|---|---|---|
| ✅ | `CVE-2026-54121` (Certighost) | Python (impacket+pycryptodomex+cryptography+pyasn1+asn1crypto) | `.venv/` installed, tested help |
| ✅ | `ResetNightmare` | PowerShell `.ps1` | run from Kali `pwsh` or copy to Windows admin box |
| ✅ | `vbkVomit` (Veeam .vbk hash dump; also VHDVomit path) | Python (requirements.txt) | `.venv/` installed |

## 3-attacker-post-admin  — 🔴 lateral / after-admin / needs admin-exfilled file

| Status | Project | Lang | Preparedness |
|---|---|---|---|
| 🧰 | `DCOMUploadExec` | C++ MSVC `.sln + .vcxproj` | build-kali.sh stub; needs mingw-w64 and may need linker tweaks for MSI COM. Builds client EXE + payload DLL |
| ✅ | `Synology-Inventory-Decryptor` | Python stdlib | run directly: `python3 decrypt.py <config.db>` — needs the admin-exfilled `config.db` first |

## 4-target-win-lowpriv  — 🟢 drop on Windows target as normal user

| Status | Project | Lang | Preparedness |
|---|---|---|---|
| 🧰 | `p3-loader` | C++ MSVC `.sln` | build-kali.sh stub; shellcode-loader framework needs you to supply a payload (msfvenom shellcode → embed) |
| 🧰 | `LegacyHive` | Single C++ file | build-kali.sh stub; **upstream stripped-down PoC** — may need rewiring |
| 🧰 | `AxHunter` | **Rust / cargo** workspace (v1 + v2 + lsa) | build-kali.sh unneeded; on Kali: `rustup target add x86_64-pc-windows-gnu && apt install mingw-w64 && cargo build --release --target x86_64-pc-windows-gnu`. **Precondition**: target has 1 of 5 anti-cheat games installed (xhunter1.sys / xhunter2.sys) |
| ✅ | `Foxit-CVE-2026-57239` (Paradoxis) | **Rust / cargo** + `elevator/` subcrate | On Kali: same as AxHunter. Precondition: Foxit Reader installed on target |
| 🧰 | `ShieldBreak` | C++ MSVC + resource (.rc) + Warden.dll | build-kali.sh stub; .rc files need windres; stub handles basics |
| 🧰 | `ShieldCrash` | C++ MSVC + MIDL-generated windefend_[chs].c + offreg.lib | build-kali.sh stub; **harder build** — the offreg.lib is a precompiled Windows static lib; may need MSVC rather than mingw |

## 5-target-win-service  — 🟠 needs SeImpersonate token (service accounts: IIS, MSSQL, Exchange)

| Status | Project | Lang | Preparedness |
|---|---|---|---|
| 🧰 | `CrystalPotato` | **Crystal lang** single `.cr` | build-kali.sh notes recommend author's release binary. Crystal cross-compile to Windows is painful; alternative: `docker run 84codes/crystal` |

## 6-target-win-admin  — 🔴 already admin on target (persistence / live hive read)

| Status | Project | Lang | Preparedness |
|---|---|---|---|
| 🧰 | `LogonStealer` | C++ MSVC + .bat registration | build-kali.sh stub; outputs a credential-provider DLL + `registerCP.bat` runs on target as admin |
| 🧰 | `HiveOracle` | C++ MSVC `/MT`, static advapi32+bcrypt, `tools\build.bat` | build-kali.sh stub; **dual-mode binary** — `secrets dump` / `hash --file` modes run anywhere no-priv; live modes need admin/SYSTEM. Grab author's release first; only compile if there's none |

## 7-target-linux-lowpriv  — 🟢 Linux normal user → root

| Status | Project | Lang | Preparedness |
|---|---|---|---|
| ✅ | `vsockdrop` (CVE-2026-53365) | C + Makefile | **built on this host** → `./exploit`, `./rootsh`, `./interp` + `liburing/`. Kernel 6.7→7.0.10 only |
| ⚠️ | `GhostLock-CVE-2026-43499` | C targeting **aarch64-android35** (`blazer-CP2A.260605.012`) | **Android-only exploit** as shipped — not generic desktop Linux. Bug class is cross-platform but PoC is Pixel-kernel specific. Keep for Android CTFs, drop for everything else |

## 8-target-linux-group  — 🟡 needs local group (lpadmin)

| Status | Project | Lang | Preparedness |
|---|---|---|---|
| ✅ | `cups2root` | Python stdlib | `python3 cups2root/cups2root.py` tested; targets Ubuntu 26.04 LTS specifically; preflight checks `lpadmin` membership and bails cleanly |

## 9-special-infra  — 🔵 you stand up rogue infrastructure

| Status | Project | Lang | Preparedness |
|---|---|---|---|
| ✅ | `NachoMDM` | Python (requirements.txt) | `.venv/` installed. Need to serve `mdmserver/` on an attacker-controlled host, then coax target local-admin user to enroll |

## Missing from the pasted list (no public PoC repo found)

- **CVE-2026-66066 Rails Active Storage Vips RCE** — only an audit-skill repo exists (`paveg/rails-activestorage-vips-audit`); no weaponized PoC yet
- **CVE-2026-62735 HTTP.sys EoP** — HackMD analysis only, no PoC
- **Plug & Pwn** — research site, no single repo

## Compile-on-Kali one-liner (run on your Kali VM once rsync'd across)

```sh
# Install everything the build-kali.sh scripts expect:
sudo apt install -y mingw-w64 mingw-w64-tools mingw-w64-common \
                    mono-devel nuget msbuild \
                    dotnet-sdk-8.0 \
                    crystal \
                    gcc-multilib make
rustup target add x86_64-pc-windows-gnu

# Then walk the tree:
find /opt/win-recon/payloads -maxdepth 3 -name build-kali.sh -executable | while read f; do
  echo "=== $f ===" ; ( cd "$(dirname "$f")" && ./build-kali.sh ) || true
done
```

## Where this plugs into win-recon

- Everything in `1-*/2-*/9-*` is run **from Kali**, parallel to `winrecon.sh`. Call them after the matching stage flags a target:
  - `scan` reveals TeamCity / Citrix / CheckPoint → run the MSF module or standalone .py
  - `web` fingerprints WordPress / PHP → run `wp2shell` or `php2shell`
  - `smb` reveals backup shares → run `vbkVomit` + `VHDVomit`
  - `ldap/kerberos` with low-priv creds → `certighost` (needs MAQ≥1) + `ResetNightmare` (needs write-UPN)
- `winrecon.sh` does NOT auto-fire anything in this tree. Pick the right bucket by hand after the report fingerprints something; this file is the lookup table.
- OS-specific privesc bundles are separate and prebuilt by their own stages:
  - `payloads/privesc-win/`   ← `./winrecon.sh -t T privesc-win`   (winPEAS, Potatoes, mimikatz, …)
  - `payloads/privesc-linux/` ← `./winrecon.sh -t T privesc-linux` (linPEAS, pspy, traitor, CDK, kernel-exploit sources, …)
- When you compile a Bucket B binary on Kali (`./build-kali.sh` in that repo), feel free to copy it into `payloads/privesc-win/` manually so the privesc-win serve one-liners cover it:
  ```sh
  cp /opt/win-recon/payloads/4-target-win-lowpriv/AxHunter/target/x86_64-pc-windows-gnu/release/axhunter_v2.exe \
     /opt/win-recon/payloads/privesc-win/
  ```
- `7-*` Linux LPE: `vsockdrop/exploit` is already built on host. Keep static-musl rebuild if you expect older glibc on target.
- `8-*` cups2root: `scp cups2root.py user@target:/tmp/; python3 /tmp/cups2root.py` once you're in `lpadmin`.

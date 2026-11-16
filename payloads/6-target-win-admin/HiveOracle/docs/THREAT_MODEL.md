# HiveOracle — threat model & use policy

## 1. Intended use

- Authorized penetration tests  
- Purple-team / detection engineering (generate volume-read IOCs)  
- Vulnerability impact demos for **arbitrary volume/sector read** bugs  
- DFIR training on locked-hive acquisition  

**Not** for unauthorized access to systems or credential theft.

### Deployment shape

| Mode | Privilege | Typical use |
|------|-----------|-------------|
| **Direct** (default) | Admin/SYSTEM opens volume in **one process** | Operator dumps (`pack local`, `file`, `ls`) |
| **Chain** (optional) | Only the byte-reader is privileged | Research / vendor arb-read impact demo |

Normal red-team use does **not** require server+client.

---

## 2. Trust boundaries

| Zone | Trust |
|------|--------|
| Volume backend process | Must be privileged or hold the bug primitive |
| Parser / CLI (client) | May be low-integrity / std user |
| Output directory | Treat as **highly sensitive** (hashes, secrets) |
| Lab pipe | Intentionally restricted ACL |

---

## 3. Attacker capabilities (research framing)

If an attacker obtains **any** primitive equivalent to:

> read N bytes at offset O from a mounted NTFS volume  

then with this class of tool they can:

- Read files they cannot `CreateFile`  
- Bypass share locks on hives  
- Bypass file DACLs (not volume access control)  
- Obtain SAM/SYSTEM/SECURITY/NTDS material **without LSASS**  

**Required for the primitive itself:** usually admin, SYSTEM, or a vulnerability elevating to that capability. The **parser** does not need privilege.

---

## 4. Assets at risk (if abused)

| Asset | Impact |
|-------|--------|
| Local account password hashes | Offline crack / PTH (with other tools) |
| LSA secrets / cached logons | Lateral / credential reuse |
| NTDS.dit | Domain-wide credential compromise |
| DPAPI / browser files | User secret material |
| Arbitrary sensitive files | Data breach |

---

## 5. What this does *not* give

- Live Kerberos tickets  
- Cleartext from LSASS SSP  
- BitLocker ciphertext decryption  
- EFS plaintext without keys  
- Network domain compromise without further steps  

---

## 6. OPSEC / detection notes (defensive view)

| Activity | Possible signals |
|----------|------------------|
| `CreateFile` on `\Device\HarddiskVolume*` / `\\.\C:` | Sysmon / kernel callbacks |
| Large sequential reads of `$MFT` region | Volume read patterns |
| Named pipe `*\HiveOracle*` or demo pipe | Pipe create/connect |
| Sudden drop of SAM+SYSTEM+SECURITY files | File create monitoring |
| Std-user process never opens SAM but writes `regf` | Correlation anomaly |

EDR focused only on LSASS may **miss** this path — important for purple teams.

---

## 7. Data handling rules

1. Prefer canary files in automated tests.  
2. Real hives: extract → validate → **wipe** (sdelete/cipher or full destroy).  
3. Never commit dumps, hex dumps of hives, or hashes of real SAM to git.  
4. Encrypt laptop disk; restrict `out/` ACLs.  
5. On shared lab VMs, treat dumps as domain-compromising material.

---

## 8. Safe public demos

| Do | Don't |
|----|--------|
| Synthetic NTFS image with fake `regf` | Live customer SAM |
| admin_only canary text file | Real NTDS |
| Screenshots of magic bytes `regf` on lab VM | Paste NTLM hashes in slides |
| Architecture diagrams | Full weaponized primitive for unpatched vendor bug without disclosure process |

---

## 9. Vulnerability research workflow

1. Identify volume/sector read primitive (bug).  
2. Adapter implements `read_fn_t`.  
3. Demonstrate `pack local` or single file as **impact**.  
4. Disclose per vendor/program rules.  
5. Lab pipe server is **not** the vulnerability — it simulates one.

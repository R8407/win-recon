# HiveOracle — detection & purple-team notes

This document helps defenders understand what HiveOracle-like activity may look like. It is not a complete detection rule pack.

---

## Behavioral differences vs LSASS tooling

| Signal class | Mimikatz / procdump LSASS | HiveOracle-class |
|--------------|---------------------------|------------------|
| Process access | High: LSASS handle, mini-dump | Usually **none** on LSASS |
| File open of `...\config\SAM` | Optional / often blocked | **Not required** |
| Volume device open | Uncommon | **Central** (`\\.\C:`, `PhysicalDrive`) |
| Output set | Dump / tickets | `SAM`+`SYSTEM`+`SECURITY`+`hashes.txt` |

---

## Possible telemetry sources

1. **Sysmon / kernel**  
   - `CreateFile` on `\Device\HarddiskVolume*`, `\\.\C:`, `\\.\PhysicalDriveN`  
   - Large `ReadFile` sequences  

2. **File creation**  
   - Same directory: `SAM`, `SYSTEM`, `SECURITY`, `hashes.txt`, `manifest.json`  
   - File headers `regf` for hives  

3. **Command line**  
   - `HiveOracle.exe grab local --volume`  
   - `secrets dump --system --sam`  

4. **Named pipe (chain mode only)**  
   - `\\.\pipe\HiveOracle_read`  
   - Lab builds use a tight DACL; real vulns may use other IPC  

5. **VSS**  
   - Access to `HarddiskVolumeShadowCopy*` device objects  

---

## Suggested hunts (conceptual)

- Process with admin rights opens volume device **and** writes multiple `regf` files under a user-writable path within a short window.  
- Non-backup software reading `$MFT` ranges at high volume.  
- Appearance of pwdump-format `hashes.txt` next to offline hives.  

Tune to your environment; backup agents and disk imaging tools create noise.

---

## Operator OPSEC (authorized tests)

| Flag | Effect |
|------|--------|
| `--delay-ms N` | Slow volume reads |
| `--max-chunk N` | Smaller I/O sizes |
| `--quiet` | Less stderr noise |

Does not hide volume opens from kernel telemetry.

---

## Related

- [THREAT_MODEL.md](THREAT_MODEL.md)  
- [USAGE.md](USAGE.md)  

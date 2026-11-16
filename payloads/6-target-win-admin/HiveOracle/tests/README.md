# Tests

## Policy

- Automated tests must **not** require live `SAM` / `NTDS`.
- Prefer synthetic canary files (`C:\tmp\admin_only.txt`) or offline NTFS images.
- Never commit extracted hives or hash material.

## Planned levels

| Level | Content | Phase |
|-------|---------|-------|
| L0 | Unit: runlists, fixup, path split | v1 |
| L1 | Offline fixture image | v1 |
| L2 | Lab canary via `\\.\C:` | MVP lab |
| L3 | `pack local` manual | MVP lab |
| L4 | Chain std-user | MVP lab |

## Manual smoke (after seed build)

```bat
tools\build.bat
out\ntfs_extract_poc.exe \\.\C: \tmp\admin_only.txt out\canary.bin
```

Parent-folder bats remain valid against the original PoC tree until CLI unifies.

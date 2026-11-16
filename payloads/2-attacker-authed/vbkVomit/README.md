# vbkvomit

Pull domain hashes straight out of a Veeam `.vbk` backup.

Reads the VBK directly, finds the NTFS volume inside, walks the MFT, reassembles
`ntds.dit` + `SAM`/`SECURITY`/`SYSTEM`, and runs impacket `secretsdump`.

## Usage

```bash
# SMB — mounts the share (needs sudo for mount.cifs), dumps, unmounts
sudo python3 vbkvomit.py -t <host> -u <user> -p <pass> -d <domain>

# Pass-the-hash
sudo python3 vbkvomit.py -t <host> -u <user> -H <lmhash>:<nthash> -d <domain>

# Local file or already-mounted share
python3 vbkvomit.py --local-path /mnt/backups/dc.vbk
```

NTDS is extracted automatically from DC backups. Use `--no-ntds` to skip it.

Loot and scan caches land in `vbkvomit_loot/` and `vbkvomit_cache/`. Re-running
against the same backup skips the slow block scan.

## Extraction modes (`-m`)

| Mode | What it does |
|------|-------------|
| `fast` (default) | Dissect resolves dedup blocks by digest and reads target files directly. Needs `pip install dissect`. |
| `mft` | Raw VBK block scan: walks FIB blocks, finds NTFS MFT, reassembles hives. No extra deps. |
| `full-extract` | Dumps every disk as a VHD/VHDX. If the VBK is on a share, use `--extract-dir /tmp` — reads and writes over the same link kill throughput. Needs `pip install dissect`. |

After `full-extract`, vbkvomit prints the exact `vhdvomit.py --local-path` command
to run against the output VHD.

## Dependencies

- `impacket` — secretsdump
- `cifs-utils` — SMB mount (`-t` mode)
- `dissect` — `fast` and `full-extract` modes (`pip install dissect`)
- `lz4` — ~5× faster block decode; falls back to pure Python without it
- `numpy` — faster ESE checksums; falls back without it

Encrypted VBKs exit immediately with a clear message (AES-256; no offline bypass).
Format internals in [research/notes.md](research/notes.md).

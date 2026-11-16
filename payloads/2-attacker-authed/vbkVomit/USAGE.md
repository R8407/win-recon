# vbkVomit — syntax quickref

Priv: 🟡 cred (SMB read on backup share) · See `README.md` for the three extraction modes (`fast` / `mft` / `full-extract`) + follow-up VHDVomit step.

```sh
cd "$(dirname "$0")" && source .venv/bin/activate
.venv/bin/python vbkvomit.py --help

# SMB (needs sudo for mount.cifs)
sudo .venv/bin/python vbkvomit.py -t HOST -u USER -p PASS -d DOMAIN

# Local file
.venv/bin/python vbkvomit.py --local-path /path/to/dc.vbk
```
